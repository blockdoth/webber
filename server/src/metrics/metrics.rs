use std::cell::Ref;
use std::time::Instant;

use crate::runtime::json::serializer::JsonWriter;
use crate::runtime::metrics::primitives::HISTOGRAM_BUCKETS;
use crate::runtime::metrics::types::DatabaseMetrics;
use crate::runtime::metrics::{
    primitives::{Counter, Gauge, Histogram, OperationMetrics},
    types::{ConnectionMetrics, HttpMetrics, RateLimiterMetrics, RenderingMetrics},
};
use std::fmt::Write;

#[derive(Debug, Clone)]
pub struct Metrics {
    pub started_at: Instant,

    pub db: DatabaseMetrics,
    pub http: HttpMetrics,
    pub connections: ConnectionMetrics,
    pub rate_limiter: RateLimiterMetrics,
    pub rendering: RenderingMetrics,
}

impl Metrics {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),

            http: HttpMetrics {
                requests_total: Counter::new(),
                request_duration: Histogram::new(),
                api_duration: Histogram::new(),
                static_asset_duration: Histogram::new(),
                template_page_duration: Histogram::new(),
                responses_2xx_total: Counter::new(),
                responses_3xx_total: Counter::new(),
                responses_4xx_total: Counter::new(),
                responses_5xx_total: Counter::new(),
                request_body_bytes_total: Counter::new(),
                response_body_bytes_total: Counter::new(),
            },

            db: DatabaseMetrics {
                queries_total: Counter::new(),
                query_duration: OperationMetrics::new(),
                errors_total: Counter::new(),
                sync: OperationMetrics::new(),
                sync_bytes_total: Counter::new(),
                sync_pending_changes: Gauge::new(),
                db_size_bytes: Gauge::new(),
            },

            connections: ConnectionMetrics {
                accepted_total: Counter::new(),
                closed_total: Counter::new(),
                active: Gauge::new(),
                accept_errors_total: Counter::new(),
                read_errors_total: Counter::new(),
                write_errors_total: Counter::new(),
                timeout_errors_total: Counter::new(),
                connection_duration: Histogram::new(),
                reqeue_count: Counter::new(),
                requeues_per_connection: Histogram::new(),
            },

            rate_limiter: RateLimiterMetrics {
                checks_total: Counter::new(),
                rejections_total: Counter::new(),
                ip_buckets: Gauge::new(),
                path_buckets: Gauge::new(),
                gc: OperationMetrics::new(),
                gc_buckets_removed_total: Counter::new(),
            },
            rendering: RenderingMetrics::new(),
        }
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    // Clanker helped with this, I couldnt be arsed
    pub fn to_openmetrics_string(&self, db: Ref<'_, DatabaseMetrics>) -> String {
        let mut out = String::with_capacity(8192);

        macro_rules! counter {
            ($name:expr, $metric:expr, $help:literal) => {{
                let name = $name;

                writeln!(out, "# TYPE {} counter", name).unwrap();
                writeln!(out, "# HELP {} {}", name, $help).unwrap();
                writeln!(out, "{}_total {}", name, $metric.get()).unwrap();
            }};
        }

        macro_rules! counter_unit {
            ($name:expr, $metric:expr, $unit:literal, $help:literal) => {{
                let name = $name;

                writeln!(out, "# TYPE {} counter", name).unwrap();
                writeln!(out, "# UNIT {} {}", name, $unit).unwrap();
                writeln!(out, "# HELP {} {}", name, $help).unwrap();
                writeln!(out, "{}_total {}", name, $metric.get()).unwrap();
            }};
        }

        macro_rules! gauge {
            ($name:expr, $metric:expr, $help:literal) => {{
                let name = $name;

                writeln!(out, "# TYPE {} gauge", name).unwrap();
                writeln!(out, "# HELP {} {}", name, $help).unwrap();
                writeln!(out, "{} {}", name, $metric.get()).unwrap();
            }};
        }

        macro_rules! gauge_unit {
            ($name:expr, $metric:expr, $unit:literal, $help:literal) => {{
                let name = $name;

                writeln!(out, "# TYPE {} gauge", name).unwrap();
                writeln!(out, "# UNIT {} {}", name, $unit).unwrap();
                writeln!(out, "# HELP {} {}", name, $help).unwrap();
                writeln!(out, "{} {}", name, $metric.get()).unwrap();
            }};
        }

        macro_rules! hist {
            ($name:expr, $metric:expr, $unit:literal, $help:literal) => {{
                let name = $name;
                let metric = &$metric;

                writeln!(out, "# TYPE {} histogram", name).unwrap();
                writeln!(out, "# UNIT {} {}", name, $unit).unwrap();
                writeln!(out, "# HELP {} {}", name, $help).unwrap();

                let mut cumulative = 0u64;

                for (i, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
                    cumulative += metric.bucket(i);

                    writeln!(
                        out,
                        "{}_bucket{{le=\"{}\"}} {}",
                        name,
                        *bound as f64 / 1_000_000_000.0,
                        cumulative
                    )
                    .unwrap();
                }

                writeln!(out, "{}_bucket{{le=\"+Inf\"}} {}", name, metric.count()).unwrap();

                writeln!(
                    out,
                    "{}_sum {}",
                    name,
                    metric.sum_ns() as f64 / 1_000_000_000.0
                )
                .unwrap();

                writeln!(out, "{}_count {}", name, metric.count()).unwrap();
            }};
        }

        macro_rules! operation {
            ($prefix:literal, $metric:expr, $unit:literal) => {{
                let m = &$metric;

                counter!(
                    concat!($prefix),
                    m.total.borrow(),
                    "Total number of operation executions"
                );

                hist!(
                    concat!($prefix, "_duration_", $unit),
                    m.duration.borrow(),
                    $unit,
                    "Duration of operation executions"
                );

                counter!(
                    concat!($prefix, "_errors"),
                    m.errors.borrow(),
                    "Total number of failed operation executions"
                );

                gauge_unit!(
                    concat!($prefix, "_last_success_timestamp_", $unit),
                    m.last_success_timestamp.borrow(),
                    $unit,
                    "Unix timestamp of the last successful execution"
                );
            }};
        }

        let uptime_counter = Gauge::new_at(self.uptime_seconds() as i64);
        gauge_unit!(
            "webber_uptime_seconds",
            uptime_counter,
            "seconds",
            "Server uptime"
        );

        counter!(
            "webber_http_requests",
            self.http.requests_total,
            "Total HTTP requests"
        );

        hist!(
            "webber_http_request_duration_seconds",
            self.http.request_duration,
            "seconds",
            "HTTP request duration"
        );

        hist!(
            "webber_http_request_duration_api_seconds",
            self.http.api_duration,
            "seconds",
            "API request duration"
        );
        hist!(
            "webber_http_request_duration_static_seconds",
            self.http.static_asset_duration,
            "seconds",
            "Static asset request duration"
        );
        hist!(
            "webber_http_request_duration_template_seconds",
            self.http.template_page_duration,
            "seconds",
            "Template page request duration"
        );

        counter!(
            "webber_http_responses_2xx",
            self.http.responses_2xx_total,
            "Successful HTTP responses"
        );
        counter!(
            "webber_http_responses_3xx",
            self.http.responses_3xx_total,
            "HTTP redirects"
        );
        counter!(
            "webber_http_responses_4xx",
            self.http.responses_4xx_total,
            "HTTP client errors"
        );
        counter!(
            "webber_http_responses_5xx",
            self.http.responses_5xx_total,
            "HTTP server errors"
        );

        counter_unit!(
            "webber_http_request_body_bytes",
            self.http.request_body_bytes_total,
            "bytes",
            "Total HTTP request body bytes"
        );
        counter_unit!(
            "webber_http_response_body_bytes",
            self.http.response_body_bytes_total,
            "bytes",
            "Total HTTP response body bytes"
        );

        counter!(
            "webber_connections_accepted",
            self.connections.accepted_total,
            "Accepted TCP connections"
        );
        gauge!(
            "webber_connections_active",
            self.connections.active,
            "Currently active TCP connections"
        );
        counter!(
            "webber_connections_closed",
            self.connections.closed_total,
            "Closed TCP connections"
        );
        counter!(
            "webber_connections_reqeued",
            self.connections.reqeue_count,
            "Reqeued TCP connections"
        );
        hist!(
            "webber_connections_connection durat",
            self.connections.connection_duration,
            "seconds",
            "TCP connection errors"
        );

        counter!(
            "webber_connections_accept_errors",
            self.connections.accept_errors_total,
            "TCP accept errors"
        );
        counter!(
            "webber_connections_read_errors",
            self.connections.read_errors_total,
            "TCP read errors"
        );
        counter!(
            "webber_connections_write_errors",
            self.connections.write_errors_total,
            "TCP write errors"
        );
        counter!(
            "webber_connections_timeout_errors",
            self.connections.timeout_errors_total,
            "TCP connection timeouts"
        );

        hist!(
            "webber_connection_duration_seconds",
            self.connections.connection_duration,
            "seconds",
            "TCP connection lifetime"
        );
        hist!(
            "webber_connection_requeues_per_connection",
            self.connections.requeues_per_connection,
            "count",
            "Requeues per connection"
        );

        counter!(
            "webber_rate_limiter_checks",
            self.rate_limiter.checks_total,
            "Total rate limiter checks"
        );
        counter!(
            "webber_rate_limiter_rejections",
            self.rate_limiter.rejections_total,
            "Total rate limiter rejections"
        );

        gauge!(
            "webber_rate_limiter_ip_buckets",
            self.rate_limiter.ip_buckets,
            "Currently active rate limiter ip buckets"
        );

        gauge!(
            "webber_rate_limiter_path_buckets",
            self.rate_limiter.path_buckets,
            "Currently active rate limiter path buckets"
        );

        operation!(
            "webber_rate_limiter_gc",
            self.rate_limiter.gc,
            "nanoseconds"
        );

        counter!(
            "webber_rate_limiter_gc_buckets_removed",
            self.rate_limiter.gc_buckets_removed_total,
            "Rate limiter buckets removed by garbage collection"
        );

        counter!(
            "webber_db_queries",
            db.queries_total,
            "Total database queries"
        );

        operation!(
            "webber_db_query_duration_seconds",
            db.query_duration,
            "nanoseconds"
        );

        counter!("webber_db_errors", db.errors_total, "Database errors");

        operation!("webber_db_sync", db.sync, "nanoseconds");

        counter_unit!(
            "webber_db_sync_bytes",
            db.sync_bytes_total,
            "bytes",
            "Total database synchronization bytes"
        );
        gauge!(
            "webber_db_sync_pending_changes",
            db.sync_pending_changes,
            "Pending database changes"
        );

        gauge_unit!(
            "webber_db_size_bytes",
            db.db_size_bytes,
            "bytes",
            "Database file size"
        );

        counter!(
            "webber_template_cache_hits",
            self.rendering.template_cache_hits,
            "Template cache hits"
        );
        counter!(
            "webber_template_cache_misses",
            self.rendering.template_cache_misses,
            "Template cache misses"
        );

        hist!(
            "webber_template_render_duration_seconds",
            self.rendering.render_duration,
            "seconds",
            "Template render duration"
        );
        writeln!(out, "# EOF").unwrap();
        out
    }

    pub fn to_json_string(&self, db: Ref<'_, DatabaseMetrics>) -> String {
        let mut writer = JsonWriter::new();

        let _ = writer.con_struct(|obj| {
            obj.field("uptime_seconds", &self.uptime_seconds())?;
            obj.field("http", &self.http)?;
            obj.field("connections", &self.connections)?;
            obj.field("database", &*db)?;
            obj.field("template_cache", &self.rendering)?;
            obj.field("rate_limiter", &self.rate_limiter)?;
            Ok(())
        });

        writer.finish_string().to_string()
    }
}
