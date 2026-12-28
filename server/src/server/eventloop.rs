use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{ErrorKind, Read};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use crate::runtime::assets::asset::AssetData;
use crate::runtime::assets::asset::AssetDataRef;
use crate::runtime::metrics::metrics::Metrics;
use crate::runtime::misc::sighandlers::SHUTDOWN;
use crate::runtime::server::cache::Cache;
use crate::runtime::server::error::IoError;
use crate::runtime::server::error::{HttpResponseCode, HttpServerError};
use crate::runtime::server::server::HttpRequestHeader;
use crate::runtime::server::server::{Connection, ResponseType};
use crate::runtime::server::services::api::ApiContext;
use crate::runtime::server::services::timer_queue::{
    Scheduler, compute_running_average_delay_bounded,
};
use crate::runtime::server::state::State;
use crate::runtime::server::{error::ServerError, router::Router, server::HttpServer};
use crate::runtime::templating::context::LocalContext;
use crate::runtime::templating::context::TemplateContext;
use crate::runtime::templating::render::Template;
use crate::runtime::templating::values::TemplateValue;
use crate::runtime::templating::values::ToTemplateValue;

const READ_BUFFER_SIZE: usize = 8192;

impl<'a> HttpServer<'a> {
    pub fn serve(&mut self) -> Result<(), ServerError> {
        self.listener
            .set_nonblocking(true)
            .expect("Unable to set socket to nonblocking mode");
        Self::set_backlog(&self.listener, 4096)?;
        Self::increase_max_fds()?;

        let mut read_buffer = [0u8; READ_BUFFER_SIZE];

        let mut last_request = Instant::now();
        let mut average_time_between_requests = Duration::from_secs(1);

        const MAX_ACCEPT_PER_ITER: usize = 64;
        const MAX_HANDLE_PER_ITER: usize = 64;

        let mut connections: BinaryHeap<Reverse<Connection>> = BinaryHeap::new();

        while !SHUTDOWN.load(Ordering::Relaxed) {
            let start_loop_iter = Instant::now();
            for _ in 0..MAX_ACCEPT_PER_ITER {
                match self.listener.accept() {
                    Ok((stream, _peer_addr)) => {
                        let now = Instant::now();
                        last_request = now;
                        stream
                            .set_nonblocking(true)
                            .expect("Failed to change blocking mode");
                        self.metrics.connections.accepted_total.inc();
                        self.metrics.connections.active.inc();
                        connections.push(Reverse(Connection::new(stream)));
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => {
                        self.metrics.connections.accept_errors_total.inc();
                        return Err(error.into());
                    }
                }
            }

            for _ in 0..MAX_HANDLE_PER_ITER {
                if let Some(Reverse(mut conn)) = connections.pop() {
                    let request_slice = match Self::read_request(&mut conn.stream, &mut read_buffer)
                    {
                        Ok(slice) => slice,
                        Err(IoError::WouldBlock) => {
                            conn.polled();
                            self.metrics.connections.reqeue_count.inc();
                            connections.push(Reverse(conn));
                            continue;
                        }
                        Err(IoError::ConnectionClosed) => {
                            continue;
                        }
                        Err(IoError::Io(err)) => {
                            println!("{err:?}");
                            self.metrics.connections.read_errors_total.inc();
                            continue;
                        }
                    };

                    self.handle_request(request_slice, &mut conn.stream)?;
                    self.metrics.connections.active.dec();
                    self.metrics.connections.closed_total.inc();
                    self.metrics
                        .connections
                        .requeues_per_connection
                        .observe(Duration::from_micros(conn.polled_count));
                    self.metrics
                        .connections
                        .connection_duration
                        .observe(conn.created.elapsed());
                } else {
                    break;
                }
            }

            let duration_since_last_request = start_loop_iter.duration_since(last_request);

            average_time_between_requests = compute_running_average_delay_bounded(
                average_time_between_requests,
                duration_since_last_request,
                Duration::from_secs(1),
            );

            Scheduler::execute_due_tasks_with_budget(self, average_time_between_requests)?;

            // print!("{:?}\r", bounded_average_time_between_requests);
            std::hint::spin_loop();
        }

        self.state.db.sync()?;
        Ok(())
    }

    fn read_request<'b>(stream: &mut TcpStream, buffer: &'b mut [u8]) -> Result<&'b [u8], IoError> {
        match stream.read(buffer) {
            Ok(0) => Err(IoError::ConnectionClosed),
            Ok(n) => Ok(&buffer[..n]),
            Err(ref error) if error.kind() == ErrorKind::WouldBlock => Err(IoError::WouldBlock),
            Err(error) => {
                println!("[{}] Read {error:?}", stream.peer_addr().unwrap());
                Err(IoError::Io(error))
            }
        }
    }

    fn handle_request(
        &mut self,
        request_slice: &[u8],
        stream: &mut TcpStream,
    ) -> Result<(), ServerError> {
        let start_timer = Instant::now();

        let (header, body) = match Self::parse_request(request_slice, &mut self.metrics) {
            Ok(request) => request,
            Err(err) => {
                eprintln!("Failed to parse request: {err}");
                return Ok(());
            }
        };
        let result = self.route_request(&header, body, stream);

        match result {
            Err(err) => match err {
                HttpServerError::StreamWriteFailed(ref io_err)
                    if matches!(
                        io_err.kind(),
                        ErrorKind::BrokenPipe
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                    ) =>
                {
                    return Ok(());
                }
                err => {
                    eprintln!("[{}] request failed: {err}", stream.peer_addr().unwrap());
                    return Ok(());
                }
            },
            Ok(response_type) => {
                let duration = start_timer.elapsed();
                self.metrics.http.request_duration.observe(duration);
                self.state.db.save_page_hit(header.path, duration)?;
                match response_type {
                    ResponseType::Asset => self.metrics.http.asset_duration.observe(duration),
                    ResponseType::Page => self.metrics.http.page_duration.observe(duration),
                    ResponseType::Api => self.metrics.http.api_duration.observe(duration),
                    ResponseType::Websocket => {}
                    ResponseType::Unknown => {}
                }
            }
        }

        Ok(())
    }

    fn route_request(
        &mut self,
        header: &HttpRequestHeader,
        body: AssetData,
        stream: &mut TcpStream,
    ) -> Result<ResponseType, HttpServerError> {
        let path = self.cache.string_cache.intern(header.path);

        if let Ok(ip) = stream.peer_addr() {
            if !self.rate_limiter.allow(
                ip.ip(),
                header.path,
                &self.cache.string_cache,
                &mut self.metrics,
            ) {
                return Self::send_response(
                    HttpResponseCode::RateLimit,
                    AssetDataRef::Empty,
                    &mut self.response_buffer,
                    stream,
                    &mut self.metrics,
                )
                .and(Ok(ResponseType::Unknown));
            }
        } else {
            return Err(HttpServerError::UnexpectedDisconnect);
        }

        #[cfg(debug_assertions)]
        if header.path == "/ws" {
            self.upgrade_websocket(header, stream)?;
            self.active_streams.push(stream.try_clone()?);
            return Ok(ResponseType::Websocket);
        }

        if path.starts_with("/api") {
            return match self.api.handle_api(
                header,
                body,
                ApiContext {
                    db: self.state.db,
                    metrics: &mut self.metrics,
                },
            ) {
                Ok(content) => Self::send_response(
                    HttpResponseCode::Ok,
                    content.as_ref(),
                    &mut self.response_buffer,
                    stream,
                    &mut self.metrics,
                )
                .and(Ok(ResponseType::Api)),
                Err(err) => self
                    .build_error_response(err, stream)
                    .and(Ok(ResponseType::Api)),
            };
        }

        if let Some(asset) = self
            .state
            .content
            .assets
            .get_ref_split(&self.router.asset_path, &path)
            && !asset.internal
        {
            return Self::send_response(
                HttpResponseCode::Ok,
                asset.data.as_ref(),
                &mut self.response_buffer,
                stream,
                &mut self.metrics,
            )
            .and(Ok(ResponseType::Asset));
        }

        match Self::serve_page(
            header,
            body,
            &mut self.render_buffer,
            &mut self.router,
            &mut self.cache,
            &mut self.state,
            &mut self.metrics,
        ) {
            Ok(content) => Self::send_response(
                HttpResponseCode::Ok,
                content,
                &mut self.response_buffer,
                stream,
                &mut self.metrics,
            )
            .and(Ok(ResponseType::Page)),
            Err(err) => self
                .build_error_response(err, stream)
                .and(Ok(ResponseType::Page)),
        }
    }

    #[cfg(debug_assertions)]
    pub fn reload_websockets(&mut self) {
        self.active_streams.retain(|stream| {
            let alive = match stream.peek(&mut [0]) {
                Ok(0) => false,
                Ok(_) => true,
                Err(ref error) if error.kind() == ErrorKind::WouldBlock => true,
                _ => false,
            };

            if alive {
                let _ = HttpServer::send_ws_message(stream, "reload");
                true
            } else {
                let _ = stream.shutdown(Shutdown::Both);
                false
            }
        });
    }

    pub fn serve_page<'b>(
        header: &HttpRequestHeader,
        _body: AssetData,
        render_buffer: &'b mut String,
        router: &mut Router,
        cache: &'b mut Cache,
        state: &mut State,
        metrics: &mut Metrics,
    ) -> Result<AssetDataRef<'b>, HttpServerError> {
        let interned_path = match cache.string_cache.get(header.path) {
            Some(str) => str,
            None if let Some(fallback) = &router.fallback => {
                return Err(HttpServerError::Redirect(fallback.to_string()));
            }
            _ => return Ok(AssetDataRef::Text(HttpResponseCode::NotFound.status_line())),
        };

        match router.static_routes.get(&interned_path) {
            Some(route) => {
                let (template, parent) =
                    Template::resolve_template(&mut state.content, &route.path)?;
                match header.path {
                    "/stats" => {
                        let stats = state
                            .db
                            .load_stats()
                            .expect("TOPO improve error handeling to make this work")
                            .to_template_value();

                        let metrics = metrics.clone().to_template_value();
                        let local_context = LocalContext::new(&state.context, "stats", &stats);
                        let local_context = LocalContext::new(&local_context, "metrics", &metrics);

                        let page = Template::render_template(
                            template,
                            parent,
                            &local_context,
                            render_buffer,
                            header.path,
                        )?;
                        Ok(AssetDataRef::Html(page))
                    }

                    _ => {
                        let page = Template::render_template_cacheable(
                            template,
                            parent,
                            &state.context,
                            render_buffer,
                            &route.path,
                            &route.path,
                            cache,
                            metrics,
                        )?;
                        if header.path == "/rss" {
                            Ok(AssetDataRef::Text(page))
                        } else {
                            Ok(AssetDataRef::Html(page))
                        }
                    }
                }
            }
            None => match router.dynamic_routes.get(&interned_path) {
                Some(dyn_route) => {
                    let page_context_var = if let Some(TemplateValue::Object(posts)) =
                        state.context.lookup(&dyn_route.list_var_name)
                        && let Some(template_value) = posts.get(&dyn_route.page_var_key)
                    {
                        template_value
                    } else {
                        todo!("slug not found");
                    };
                    let local_context = LocalContext::new(
                        &state.context,
                        &dyn_route.page_var_name,
                        page_context_var,
                    );

                    let (template, parent) =
                        Template::resolve_template(&mut state.content, &dyn_route.template_path)?;

                    let page = Template::render_template_cacheable(
                        template,
                        parent,
                        &local_context,
                        render_buffer,
                        &dyn_route.template_path,
                        &dyn_route.slug,
                        cache,
                        metrics,
                    )?;
                    Ok(AssetDataRef::Html(page))
                }

                None if let Some(fallback) = &router.fallback => {
                    // println!("Path {} not found, redirecting to {fallback}", header.path);

                    Err(HttpServerError::Redirect(fallback.to_string()))
                }
                _ => Ok(AssetDataRef::Text(HttpResponseCode::NotFound.status_line())),
            },
        }
    }
}
