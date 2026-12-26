use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;

use crate::runtime::assets::asset::AssetData;
use crate::runtime::assets::parsers::image::GalleryImage;
use crate::runtime::config::parser::TomlishValue;
use crate::runtime::db::db::{PageMetric, Stats};
use crate::runtime::jpeg::exif::ExifMetadata;
use crate::runtime::markdown::parser::{MarkdownFile, MarkdownPost, ParsedMarkdown};
use crate::runtime::markdown::syntax::SyntaxHighlightLang;
use crate::runtime::metrics::metrics::Metrics;
use crate::runtime::metrics::primitives::{HISTOGRAM_BUCKETS, Histogram, OperationMetrics};
use crate::runtime::metrics::types::{
    ConnectionMetrics, DatabaseMetrics, HttpMetrics, RateLimiterMetrics, RenderingMetrics,
};
use crate::runtime::misc::date::Date;
use crate::runtime::templating::error::{TemplateError, TemplateErrorMsg};
use crate::runtime::templating::lexer::TemplatePosData;
use std::fmt;
use std::fmt::Debug;
use std::hash::BuildHasher;
use std::hash_map;
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug)]
pub enum TemplateValue {
    Text(Rc<str>),
    Number(i64),
    Date(Date),
    Bool(bool),
    List(Vec<TemplateValue>),
    Object(HashMap<String, TemplateValue>),
    Null,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplateValueKind {
    Text,
    Number,
    Bool,
    Date,
    List,
    Object,
    Null,
}

impl TemplateValue {
    pub fn kind(&self) -> TemplateValueKind {
        match self {
            TemplateValue::Text(_) => TemplateValueKind::Text,
            TemplateValue::Number(_) => TemplateValueKind::Number,
            TemplateValue::Bool(_) => TemplateValueKind::Bool,
            TemplateValue::Date(_) => TemplateValueKind::Date,
            TemplateValue::List(_) => TemplateValueKind::List,
            TemplateValue::Object(_) => TemplateValueKind::Object,
            TemplateValue::Null => TemplateValueKind::Null,
        }
    }
}

impl fmt::Display for TemplateValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TemplateValue::Text(text) => write!(f, "{text}"),
            TemplateValue::Number(number) => write!(f, "{number}"),
            TemplateValue::Bool(boolean) => write!(f, "{boolean}"),
            TemplateValue::List(list) => write!(f, "{list:?}"),
            TemplateValue::Object(object) => write!(f, "{object:?}"),
            TemplateValue::Date(date) => write!(f, "{date}"),
            TemplateValue::Null => write!(f, ""),
        }
    }
}

impl TemplateValue {
    pub fn cmp(&self, other: &Self, pos: &TemplatePosData) -> Result<Ordering, TemplateError> {
        match (self, other) {
            (Self::Number(a), Self::Number(b)) => Ok(a.cmp(b)),
            (Self::Date(a), Self::Date(b)) => Ok(a.cmp(b)),
            (a, b) => Err(TemplateError::new(
                TemplateErrorMsg::CanNotCompare(a.kind(), b.kind()),
                pos.clone(),
            )),
        }
    }
}

pub trait ToTemplateValue: Sized {
    fn to_template_value(self) -> TemplateValue;
}

impl ToTemplateValue for TemplateValue {
    fn to_template_value(self) -> TemplateValue {
        self
    }
}

impl ToTemplateValue for String {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Text(Rc::from(self))
    }
}

impl ToTemplateValue for &String {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Text(Rc::from(self.as_str()))
    }
}

impl ToTemplateValue for &str {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Text(Rc::from(self))
    }
}

impl ToTemplateValue for bool {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Bool(self)
    }
}

impl ToTemplateValue for SystemTime {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Text(Rc::from(format!(
            "{:?}",
            self.duration_since(SystemTime::UNIX_EPOCH)
        )))
    }
}

impl<T: ToTemplateValue> ToTemplateValue for Vec<T> {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::List(
            self.into_iter()
                .map(ToTemplateValue::to_template_value)
                .collect(),
        )
    }
}

impl<K, V, S> ToTemplateValue for HashMap<K, V, S>
where
    K: Into<String>,
    V: ToTemplateValue,
    S: BuildHasher,
{
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Object(
            self.into_iter()
                .map(|(key, value)| (key.into(), value.to_template_value()))
                .collect(),
        )
    }
}

impl ToTemplateValue for Duration {
    fn to_template_value(self) -> TemplateValue {
        format!("{:.2?}", self).to_template_value()
    }
}
impl ToTemplateValue for i64 {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Number(self)
    }
}

impl ToTemplateValue for u64 {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Number(self as i64)
    }
}

impl ToTemplateValue for PageMetric {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
          "path".to_string() => self.page.to_string().to_template_value(),
          "avg".to_string() =>  self.avg_loadtime.to_template_value(),
          "count".to_string() => self.count.to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for Stats {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
          "pages".to_string() => self.pages.to_template_value(),
          "start_time".to_string() => self.start_time.to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for SyntaxHighlightLang {
    fn to_template_value(self) -> TemplateValue {
        use SyntaxHighlightLang::*;

        match self {
            Bash | C | Clike | Css | Haskell | Nix | Rust | Markdown | Markup | Elixir | Html
            | Javascript | Typescript => self.to_str().to_owned().to_template_value(),
        }
    }
}

impl ToTemplateValue for AssetData {
    fn to_template_value(self) -> TemplateValue {
        use AssetData::*;
        match self {
            Png(_) => todo!(
                "Cant insert png into context directly, use AssetData::to_template_value_with_path instead"
            ),
            Jpeg(_) => todo!(
                "Cant insert jpeg into context directly, use AssetData::to_template_value_with_path instead"
            ),
            Ico(_) | Woff2(_) | Otf(_) | Unknown(_) | Wasm(_) => {
                todo!("Cant insert binary assets into context yet")
            }
            Empty => todo!("not sure what to do with this"),
            Html(s) | Css(s) | Js(s) | Json(s) => s.to_template_value(),
            Text(base) | UnknownText(base) => {
                if let Some(s) = base.strip_prefix("::::")
                    && let Some((parse_grammar, rest)) = s.split_once("::::\n")
                {
                    TemplateValue::parse_from_grammar(&base, parse_grammar, rest)
                } else {
                    base.to_template_value()
                }
            }
            Markdown(parsed) => parsed.to_template_value(),
        }
    }
}

impl<T> ToTemplateValue for Cow<'static, T>
where
    T: ToOwned + ?Sized,
    T::Owned: ToTemplateValue,
{
    fn to_template_value(self) -> TemplateValue {
        match self {
            Cow::Borrowed(inner) => inner.to_owned().to_template_value(),
            Cow::Owned(inner) => inner.to_template_value(),
        }
    }
}

impl ToTemplateValue for MarkdownPost {
    fn to_template_value(self) -> TemplateValue {
        let published = match self.metadata.published {
            Ok(date) => date.to_template_value(),
            Err(err) => (*err).to_owned().to_template_value(),
        };

        let summary = self
            .metadata
            .summary
            .clone()
            .unwrap_or("No summary provided".to_owned())
            .to_template_value();

        let highlighted_langs = SyntaxHighlightLang::include_dependencies(&self.highlighted_langs);

        hash_map! {
          "title" => self.metadata.title.to_template_value(),
          "slug" => self.metadata.slug.to_template_value(),
          "published" => published,
          "tags" => self.metadata.tags.to_template_value(),
          "images" => self.images.to_template_value(),
          "summary" => summary,
          "draft" => self.metadata.draft.to_template_value(),
          "content" => self.html.to_template_value(),
          "highlighted_langs" => highlighted_langs.to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for MarkdownFile {
    fn to_template_value(self) -> TemplateValue {
        let highlighted_langs = SyntaxHighlightLang::include_dependencies(&self.highlighted_langs);
        hash_map! {
          "content" => self.html.to_template_value(),
          "highlighted_langs" => highlighted_langs.to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for ParsedMarkdown {
    fn to_template_value(self) -> TemplateValue {
        match self {
            ParsedMarkdown::Post(markdown_post) => markdown_post.to_template_value(),
            ParsedMarkdown::File(markdown_file) => markdown_file.to_template_value(),
        }
    }
}
impl ToTemplateValue for Date {
    fn to_template_value(self) -> TemplateValue {
        TemplateValue::Date(self)
    }
}

impl ToTemplateValue for GalleryImage {
    fn to_template_value(self) -> TemplateValue {
        let mut base = hash_map! {
          "path" =>  self.path.to_template_value(),
          "height" => (self.height as i64).to_template_value(),
          "width" => (self.width as i64).to_template_value(),
        };

        if let Some(metadata) = self.metadata {
            base.insert("metadata", metadata.to_template_value());
        }

        base.to_template_value()
    }
}

impl ToTemplateValue for ExifMetadata {
    fn to_template_value(self) -> TemplateValue {
        let mut obj = HashMap::new();

        if let Some(value) = self.orientation {
            obj.insert("orientation".to_owned(), (value as i64).to_template_value());
        }
        if let Some(value) = self.model {
            obj.insert("model".to_owned(), value.to_template_value());
        }

        if let Some(value) = self.datetime_original {
            obj.insert("datetime_original".to_owned(), value.to_template_value());
        }
        if let Some(value) = self.iso {
            obj.insert("iso".to_owned(), (value as i64).to_template_value());
        }
        if let Some(value) = self.exposure_time {
            obj.insert(
                "exposure_time".to_owned(),
                format!("1/{}", 1.0 / value).to_template_value(),
            );
        }
        if let Some(value) = self.f_number {
            obj.insert(
                "f_number".to_owned(),
                format!("{value:.1}").to_template_value(),
            );
        }
        if let Some(value) = self.focal_length {
            obj.insert(
                "focal_length".to_owned(),
                format!("{value:.1}").to_template_value(),
            );
        }

        TemplateValue::Object(obj)
    }
}

impl ToTemplateValue for TomlishValue {
    fn to_template_value(self) -> TemplateValue {
        match self {
            TomlishValue::Number(n) => n.to_template_value(),
            TomlishValue::String(s) => s.to_template_value(),
            TomlishValue::Boolean(b) => b.to_template_value(),
            TomlishValue::Array(values) => TemplateValue::List(
                values
                    .into_iter()
                    .map(ToTemplateValue::to_template_value)
                    .collect(),
            ),
            TomlishValue::Object(entries) => TemplateValue::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, value.to_template_value()))
                    .collect(),
            ),
            TomlishValue::Path(path, _)
            | TomlishValue::ContentPath(path, _)
            | TomlishValue::Route(path) => path.to_template_value(),
        }
    }
}

impl ToTemplateValue for Histogram {
    fn to_template_value(self) -> TemplateValue {
        let mut buckets: Vec<TemplateValue> = Vec::with_capacity(13);
        for (i, &bound_ns) in HISTOGRAM_BUCKETS.iter().enumerate() {
            buckets.push(
                hash_map! {
                    "le".to_string() => bound_ns.to_template_value(),
                    "count".to_string() => self.bucket(i).to_template_value(),
                }
                .to_template_value(),
            );
        }
        buckets.push(
            hash_map! {
                "le".to_string() => "+Inf".to_template_value(),
                "count".to_string() => self.bucket(12).to_template_value(),
            }
            .to_template_value(),
        );
        hash_map! {
            "count".to_string() => self.count().to_template_value(),
            "sum_ns".to_string() => self.sum_ns().to_template_value(),
            "buckets".to_string() => buckets.to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for OperationMetrics {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
            "total".to_string() => self.total.into_inner().get().to_template_value(),
            "errors".to_string() => self.errors.into_inner().get().to_template_value(),
            "last_success_timestamp".to_string() => {
                self.last_success_timestamp.into_inner().get().to_template_value()
            }
        }
        .to_template_value()
    }
}

impl ToTemplateValue for HttpMetrics {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
            "requests_total".to_string() => self.requests_total.get().to_template_value(),
            "request_duration".to_string() => self.request_duration.to_template_value(),
            "api_duration".to_string() => self.api_duration.to_template_value(),
            "static_asset_duration".to_string() => self.static_asset_duration.to_template_value(),
            "template_page_duration".to_string() => self.template_page_duration.to_template_value(),
            "responses_2xx".to_string() => self.responses_2xx_total.get().to_template_value(),
            "responses_3xx".to_string() => self.responses_3xx_total.get().to_template_value(),
            "responses_4xx".to_string() => self.responses_4xx_total.get().to_template_value(),
            "responses_5xx".to_string() => self.responses_5xx_total.get().to_template_value(),
            "request_body_bytes".to_string() => self.request_body_bytes_total.get().to_template_value(),
            "response_body_bytes".to_string() => self.response_body_bytes_total.get().to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for ConnectionMetrics {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
            "accepted_total".to_string() => self.accepted_total.get().to_template_value(),
            "active".to_string() => self.active.get().to_template_value(),
            "closed_total".to_string() => self.closed_total.get().to_template_value(),
            "accept_errors_total".to_string() => self.accept_errors_total.get().to_template_value(),
            "read_errors_total".to_string() => self.read_errors_total.get().to_template_value(),
            "write_errors_total".to_string() => self.write_errors_total.get().to_template_value(),
            "timeout_errors_total".to_string() => self.timeout_errors_total.get().to_template_value(),
            "connection_duration".to_string() => self.connection_duration.to_template_value(),
            "reqeue_count".to_string() => self.reqeue_count.get().to_template_value(),
            "requeues_per_connection".to_string() => self.requeues_per_connection.to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for DatabaseMetrics {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
            "queries_total".to_string() => self.queries_total.get().to_template_value(),
            "query_duration".to_string() => self.query_duration.to_template_value(),
            "errors_total".to_string() => self.errors_total.get().to_template_value(),
            "sync".to_string() => self.sync.to_template_value(),
            "sync_bytes_total".to_string() => self.sync_bytes_total.get().to_template_value(),
            "sync_pending_changes".to_string() => self.sync_pending_changes.get().to_template_value(),
            "db_size_bytes".to_string() => self.db_size_bytes.get().to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for RateLimiterMetrics {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
            "checks_total".to_string() => self.checks_total.get().to_template_value(),
            "rejections_total".to_string() => self.rejections_total.get().to_template_value(),
            "ip_buckets".to_string() => self.ip_buckets.get().to_template_value(),
            "path_buckets".to_string() => self.path_buckets.get().to_template_value(),
            "gc".to_string() => self.gc.to_template_value(),
            "gc_buckets_removed_total".to_string() => self.gc_buckets_removed_total.get().to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for RenderingMetrics {
    fn to_template_value(self) -> TemplateValue {
        hash_map! {
            "render_duration".to_string() => self.render_duration.to_template_value(),
            "template_cache_hits".to_string() => self.template_cache_hits.get().to_template_value(),
            "template_cache_misses".to_string() => self.template_cache_misses.get().to_template_value(),
        }
        .to_template_value()
    }
}

impl ToTemplateValue for Metrics {
    fn to_template_value(self) -> TemplateValue {
        let uptime = self.uptime_seconds();
        hash_map! {
            "uptime".to_string() => uptime.to_template_value(),
            "http".to_string() => self.http.to_template_value(),
            "connections".to_string() => self.connections.to_template_value(),
            "db".to_string() => self.db.to_template_value(),
            "rate_limiter".to_string() => self.rate_limiter.to_template_value(),
            "rendering".to_string() => self.rendering.to_template_value(),
        }
        .to_template_value()
    }
}
