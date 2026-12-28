use std::fmt::Debug;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use std::vec;
use std::{os::fd::AsRawFd, os::raw::c_int};

use crate::API_DYN_LIB_PATH;
use crate::runtime::assets::asset::{AssetData, AssetDataRef, AssetTyp};
use crate::runtime::config::config::Config;
use crate::runtime::db::db::Db;
use crate::runtime::metrics::metrics::Metrics;
use crate::runtime::misc::byte_stuff::{base64, sha1};
use crate::runtime::server::cache::Cache;
use crate::runtime::server::error::{HttpResponseCode, HttpServerError};
use crate::runtime::server::router::Router;
use crate::runtime::server::services::api::Api;
use crate::runtime::server::services::ratelimiter::RateLimiter;
use crate::runtime::server::services::timer_queue::Scheduler;
use crate::runtime::server::state::State;

unsafe extern "C" {
    fn listen(fd: c_int, backlog: c_int) -> c_int;
}

#[derive(Debug)]
pub enum ResponseType {
    Asset,
    Page,
    Api,
    Websocket,
    Unknown,
}

pub struct HttpServer<'a> {
    pub response_buffer: Vec<u8>,
    pub render_buffer: String,
    #[cfg(debug_assertions)]
    pub active_streams: Vec<TcpStream>,

    pub router: Router,
    pub state: State<'a>,
    pub listener: TcpListener,
    pub metrics: Metrics,
    pub cache: Cache,
    pub scheduler: Scheduler,
    pub api: Api,
    pub rate_limiter: RateLimiter,
}

impl<'a> HttpServer<'a> {
    pub fn new(config: Config, db: &'a mut Db) -> Self {
        let socket_addr = format!("{}:{}", config.host, config.port);

        let mut cache = Cache::new();
        let mut state = State::new(&config, db);
        let mut rate_limiter = RateLimiter::from_config(&config);
        let scheduler = Scheduler::from_config(&config);
        let router = Router::new(config, &mut cache, &mut state, &mut rate_limiter);

        let api = Api::new(API_DYN_LIB_PATH, 0);
        let metrics = Metrics::new();

        let listener: TcpListener =
            TcpListener::bind(&socket_addr).expect("Unable to bind to socket");
        println!("Started listening on socket http://{socket_addr}");

        Self {
            response_buffer: Vec::with_capacity(64 * 1024),
            render_buffer: String::with_capacity(64 * 1024),
            #[cfg(debug_assertions)]
            active_streams: vec![],
            router,
            state,
            listener,
            metrics,
            cache,
            scheduler,
            api,
            rate_limiter,
        }
    }
    pub fn set_backlog(listener: &TcpListener, backlog: c_int) -> io::Result<()> {
        if unsafe { listen(listener.as_raw_fd(), backlog) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn increase_max_fds() -> std::io::Result<()> {
        #[repr(C)]
        struct RLimit {
            current: u64,
            maximum: u64,
        }

        unsafe extern "C" {
            fn getrlimit(resource: i32, limit: *mut RLimit) -> i32;
            fn setrlimit(resource: i32, limit: *const RLimit) -> i32;
        }

        const RLIMIT_NOFILE: i32 = 7;

        unsafe {
            let mut limit = RLimit {
                current: 0,
                maximum: 0,
            };

            if getrlimit(RLIMIT_NOFILE, &mut limit) != 0 {
                return Err(io::Error::last_os_error());
            }

            limit.current = limit.maximum;

            if setrlimit(RLIMIT_NOFILE, &limit) != 0 {
                return Err(io::Error::last_os_error());
            }

            // if getrlimit(RLIMIT_NOFILE, &mut limit) != 0 {
            //     return Err(io::Error::last_os_error());
            // }
            // println!("current fd limit {}", limit.current);
        }

        Ok(())
    }
    pub fn upgrade_websocket(
        &mut self,
        header: &HttpRequestHeader,
        stream: &mut TcpStream,
    ) -> Result<(), HttpServerError> {
        if let Some(_) = header.upgrade
            && let Some(sec_websocket_key) = header.sec_websocket_key
            && let Some(_) = header.sec_websocket_version
        {
            let magic_string = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            let websocket_accept = base64(&sha1(&format!(
                "{}{magic_string}",
                sec_websocket_key.trim()
            )));

            self.response_buffer.clear();
            write!(self.response_buffer,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {websocket_accept}\r\n\r\n"
            ).expect("writing in a Vec<u8> can not fail");
            stream.write_all(&self.response_buffer)?;
        } else {
            println!("Failed");
            Self::send_response(
                HttpResponseCode::BadRequest,
                AssetDataRef::Text("Invalid websocket upgrade request"),
                &mut self.response_buffer,
                stream,
                &mut self.metrics,
            )?;
        }
        Ok(())
    }

    pub fn send_ws_message(mut stream: &TcpStream, msg: &str) -> Result<(), HttpServerError> {
        let mut frame = Vec::new();
        frame.push(0x81); // first bit for FIN frame and 8th bit for message type text
        frame.push(msg.len() as u8); // should technically u7, but not needed for my use case
        frame.extend_from_slice(msg.as_bytes());
        stream.write_all(&frame)?;
        stream.flush()?;
        Ok(())
    }

    pub fn parse_request<'b>(
        buffer: &'b [u8],
        metrics: &mut Metrics,
    ) -> Result<(HttpRequestHeader<'b>, AssetData), HttpServerError> {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let header_str = str::from_utf8(&buffer[..pos])
                .map_err(|_| HttpServerError::MalformedRequest)
                .expect("fix after 0 alloc");

            let header = HttpRequestHeader::parse(header_str).expect("Unable to parse header");

            let body = &buffer[pos + 4..];
            let content = AssetData::from_asset_type(body, &header.content_typ);

            metrics.http.request_body_bytes_total.add(body.len() as u64);
            metrics.http.requests_total.inc();
            Ok((header, content))
        } else {
            Err(HttpServerError::MalformedRequest)
        }
    }

    pub fn send_response<'b>(
        code: HttpResponseCode,
        content: AssetDataRef<'b>,
        response_buffer: &'b mut Vec<u8>,
        stream: &mut TcpStream,
        metrics: &mut Metrics,
    ) -> Result<(), HttpServerError> {
        let cache_control = match content {
            AssetDataRef::Png(_)
            | AssetDataRef::Ico(_)
            | AssetDataRef::Css(_)
            | AssetDataRef::Js(_) => "Cache-Control: public, max-age=3600\r\n",
            _ => "",
        };

        let body = content.as_bytes();
        response_buffer.clear();
        write!(
            response_buffer,
            "HTTP/1.1 {code}\r\n\
            Content-Type: {}\r\n\
            Content-Length: {}\r\n\
            {cache_control}\
            Connection: close\r\n\r\n",
            content.html_typ_string(),
            body.len(),
        )
        .expect("writing to Vec<u8> cannot fail");

        metrics.http.inc_from_http_response_code(&code);
        metrics
            .http
            .response_body_bytes_total
            .add(body.len() as u64);

        response_buffer.extend_from_slice(body);
        Self::write_all_nonblocking(stream, response_buffer)?;
        Ok(())
    }

    // Required to transmit larger payloads that dont fit into the kernel buffer
    fn write_all_nonblocking(stream: &mut TcpStream, mut buffer: &[u8]) -> io::Result<()> {
        while !buffer.is_empty() {
            match stream.write(buffer) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write response",
                    ));
                }
                Ok(n) => buffer = &buffer[n..],
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::hint::spin_loop();
                }
                Err(e) => return Err(e),
            }
        }

        Ok(())
    }

    pub fn build_error_response(
        &mut self,
        err: HttpServerError,
        stream: &mut TcpStream,
    ) -> Result<(), HttpServerError> {
        match err {
            HttpServerError::Redirect(redirect_path) => Self::send_response(
                HttpResponseCode::Redirect(&redirect_path),
                AssetDataRef::Empty,
                &mut self.response_buffer,
                stream,
                &mut self.metrics,
            ),

            HttpServerError::TemplatingError(err) => {
                let error_template = self
                    .router
                    .error_page
                    .as_ref()
                    .and_then(|path| self.state.content.templates.get(path))
                    .and_then(|result| result.as_ref().ok());
                let err_str = err.render_error(error_template, &mut self.render_buffer);

                Self::send_response(
                    HttpResponseCode::Ok,
                    AssetDataRef::Html(&err_str),
                    &mut self.response_buffer,
                    stream,
                    &mut self.metrics,
                )
            }

            err => {
                println!("Server error {err:#?}");

                Self::send_response(
                    HttpResponseCode::InternalServer,
                    AssetDataRef::Empty,
                    &mut self.response_buffer,
                    stream,
                    &mut self.metrics,
                )
            }
        }
    }
}

#[derive(Debug)]
pub struct HttpRequestHeader<'a> {
    _typ: HttpRequestType,
    pub path: &'a str,
    pub query: Option<&'a str>,
    _origin: Option<&'a str>,
    _user_agent: Option<&'a str>,
    pub sec_websocket_key: Option<&'a str>,
    pub sec_websocket_version: Option<&'a str>,
    pub upgrade: Option<&'a str>,
    pub content_typ: AssetTyp,
}

#[derive(Debug)]
#[allow(clippy::upper_case_acronyms)]
pub enum HttpRequestType {
    GET,
}

impl<'a> HttpRequestHeader<'a> {
    fn parse(header_str: &'a str) -> Result<HttpRequestHeader<'a>, HttpServerError> {
        let mut lines = header_str.lines();

        let first_line = lines.next().expect("Unable to get next line");
        let mut first_line_words = first_line.split_ascii_whitespace();

        let request_type = match first_line_words.next() {
            Some("GET") => HttpRequestType::GET,
            Some(invalid) => return Err(HttpServerError::InvalidRequestType(invalid.to_string())),
            None => return Err(HttpServerError::MalformedRequest),
        };

        let (path, query) = if let Some(path) = first_line_words.next() {
            Self::split_query(path)
        } else {
            return Err(HttpServerError::MalformedRequest);
        };

        let mut origin = None;
        let mut sec_websocket_key = None;
        let mut sec_websocket_version = None;
        let mut user_agent = None;
        let mut upgrade = None;
        let mut content_typ = AssetTyp::Unknown;

        for line in lines {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };

            let value = value.trim_ascii_start();
            match key {
                k if k.eq_ignore_ascii_case("origin") => origin = Some(value),
                k if k.eq_ignore_ascii_case("user-agent") => user_agent = Some(value),
                k if k.eq_ignore_ascii_case("content-type") => {
                    content_typ = match value {
                        "text/plain" => AssetTyp::Text,
                        "text/html" => AssetTyp::Html,
                        "text/css" => AssetTyp::Css,
                        "text/javascript" => AssetTyp::Js,
                        "image/png" => AssetTyp::Png,
                        _ => AssetTyp::Unknown,
                    }
                }

                #[cfg(debug_assertions)]
                k if k.eq_ignore_ascii_case("sec-websocket-key") => sec_websocket_key = Some(value),
                #[cfg(debug_assertions)]
                k if k.eq_ignore_ascii_case("sec-websocket-version") => {
                    sec_websocket_version = Some(value)
                }
                #[cfg(debug_assertions)]
                k if k.eq_ignore_ascii_case("upgrade") => upgrade = Some(value),

                _ => {}
            }
        }

        Ok(HttpRequestHeader {
            _typ: request_type,
            path,
            query,
            _origin: origin,
            _user_agent: user_agent,
            sec_websocket_key,
            sec_websocket_version,
            upgrade,
            content_typ,
        })
    }
    fn split_query(path: &str) -> (&str, Option<&str>) {
        if let Some(pos) = path.as_bytes().iter().position(|&b| b == b'?') {
            let query = &path[pos + 1..];
            let path = &path[..pos];
            let query = query.split_once('#').map_or(query, |(q, _)| q);
            (path, Some(query))
        } else {
            let end = path
                .as_bytes()
                .iter()
                .position(|&b| b == b'#')
                .unwrap_or(path.len());
            (&path[..end], None)
        }
    }
}

pub struct Connection {
    pub stream: TcpStream,
    pub created: Instant,
    pub last_polled: Option<Instant>,
    pub polled_count: u64,
}

impl Connection {
    pub fn new(stream: TcpStream) -> Self {
        Connection {
            created: Instant::now(),
            stream,
            last_polled: None,
            polled_count: 0,
        }
    }

    pub fn polled(&mut self) {
        self.last_polled = Some(Instant::now());
        self.polled_count += 1;
    }

    fn priority(&self) -> Option<Instant> {
        self.last_polled.map(|last| {
            last - Duration::from_millis(self.polled_count) // Some heuristic
        })
    }
}

impl PartialEq for Connection {
    fn eq(&self, other: &Self) -> bool {
        self.last_polled == other.last_polled && self.polled_count == other.polled_count
    }
}

impl Eq for Connection {}
impl PartialOrd for Connection {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Connection {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority().cmp(&other.priority())
    }
}
