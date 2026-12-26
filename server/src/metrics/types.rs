use crate::runtime::{
    metrics::primitives::{Counter, Gauge, Histogram, OperationMetrics},
    server::error::HttpResponseCode,
};
#[derive(Debug, Clone)]
pub struct HttpMetrics {
    pub requests_total: Counter,
    pub request_duration: Histogram,

    pub api_duration: Histogram,
    pub static_asset_duration: Histogram,
    pub template_page_duration: Histogram,

    pub responses_2xx_total: Counter,
    pub responses_3xx_total: Counter,
    pub responses_4xx_total: Counter,
    pub responses_5xx_total: Counter,

    pub request_body_bytes_total: Counter,
    pub response_body_bytes_total: Counter,
}

impl HttpMetrics {
    pub fn inc_from_http_response_code(&mut self, code: &HttpResponseCode) {
        match code {
            HttpResponseCode::Ok => self.responses_2xx_total.inc(),
            HttpResponseCode::Redirect(_) => self.responses_3xx_total.inc(),
            HttpResponseCode::BadRequest => self.responses_4xx_total.inc(),
            HttpResponseCode::NotFound => self.responses_4xx_total.inc(),
            HttpResponseCode::InternalServer => self.responses_5xx_total.inc(),
            HttpResponseCode::RateLimit => self.responses_4xx_total.inc(),
        }
    }
}
#[derive(Debug, Clone)]
pub struct ConnectionMetrics {
    pub accepted_total: Counter,
    pub active: Gauge,
    pub closed_total: Counter,

    pub accept_errors_total: Counter,
    pub read_errors_total: Counter,
    pub write_errors_total: Counter,
    pub timeout_errors_total: Counter,

    pub connection_duration: Histogram,
    pub reqeue_count: Counter,
    pub requeues_per_connection: Histogram,
}

#[derive(Debug, Clone)]
pub struct RenderingMetrics {
    pub render_duration: Histogram,
    pub template_cache_hits: Counter,
    pub template_cache_misses: Counter,
}

impl RenderingMetrics {
    pub fn new() -> Self {
        Self {
            render_duration: Histogram::new(),
            template_cache_hits: Counter::new(),
            template_cache_misses: Counter::new(),
        }
    }
}

impl Default for RenderingMetrics {
    fn default() -> Self {
        Self::new()
    }
}
#[derive(Debug, Clone)]
pub struct RateLimiterMetrics {
    pub checks_total: Counter,
    pub rejections_total: Counter,
    pub ip_buckets: Gauge,
    pub path_buckets: Gauge,

    pub gc: OperationMetrics,
    pub gc_buckets_removed_total: Counter,
}

#[derive(Debug, Clone)]
pub struct DatabaseMetrics {
    pub queries_total: Counter,
    pub query_duration: OperationMetrics,
    pub errors_total: Counter,

    pub sync: OperationMetrics,
    pub sync_bytes_total: Counter,
    pub sync_pending_changes: Gauge,

    pub db_size_bytes: Gauge,
}

#[allow(clippy::new_without_default)]
impl DatabaseMetrics {
    pub fn new() -> Self {
        Self {
            queries_total: Counter::new(),
            query_duration: OperationMetrics::new(),
            errors_total: Counter::new(),
            sync: OperationMetrics::new(),
            sync_bytes_total: Counter::new(),
            sync_pending_changes: Gauge::new(),
            db_size_bytes: Gauge::new(),
        }
    }
}
