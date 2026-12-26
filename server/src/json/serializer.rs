use crate::runtime::{
    json::{error::JsonError, traits::Serialize},
    metrics::primitives::{Counter, Gauge, HISTOGRAM_BUCKETS, Histogram, OperationMetrics},
    metrics::types::{
        ConnectionMetrics, DatabaseMetrics, HttpMetrics, RateLimiterMetrics, RenderingMetrics,
    },
};

pub struct StructWriter<'a> {
    writer: &'a mut JsonWriter,
    first: bool,
}

impl StructWriter<'_> {
    pub fn field(&mut self, name: &str, value: &impl Serialize) -> Result<(), JsonError> {
        if !self.first {
            self.writer.buffer.push(b',');
        }

        self.first = false;

        name.serialize(self.writer)?;
        self.writer.buffer.push(b':');
        value.serialize(self.writer)
    }

    pub fn nested(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut StructWriter) -> Result<(), JsonError>,
    ) -> Result<(), JsonError> {
        if !self.first {
            self.writer.buffer.push(b',');
        }
        self.first = false;

        name.serialize(self.writer)?;
        self.writer.buffer.push(b':');
        self.writer.con_struct(f)
    }
}

pub struct JsonWriter {
    pub buffer: Vec<u8>,
}

impl JsonWriter {
    pub fn new() -> Self {
        JsonWriter { buffer: Vec::new() }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buffer
    }

    pub fn finish_string(&self) -> &str {
        unsafe { str::from_utf8_unchecked(&self.buffer) }
    }

    pub fn con_struct(
        &mut self,
        f: impl FnOnce(&mut StructWriter) -> Result<(), JsonError>,
    ) -> Result<(), JsonError> {
        self.buffer.push(b'{');

        let mut state = StructWriter {
            writer: self,
            first: true,
        };

        f(&mut state)?;

        state.writer.buffer.push(b'}');

        Ok(())
    }
}

impl Default for JsonWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Serialize for &str {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.buffer.push(b'"');

        for byte in self.bytes() {
            match byte {
                b'"' => out.buffer.extend_from_slice(b"\\\""),
                b'\\' => out.buffer.extend_from_slice(b"\\\\"),
                b'\n' => out.buffer.extend_from_slice(b"\\n"),
                b'\r' => out.buffer.extend_from_slice(b"\\r"),
                b'\t' => out.buffer.extend_from_slice(b"\\t"),
                _ => out.buffer.push(byte),
            }
        }

        out.buffer.push(b'"');

        Ok(())
    }
}

impl Serialize for String {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        self.as_str().serialize(out)?;
        Ok(())
    }
}

impl Serialize for i64 {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        let s = format!("{}", self);
        out.buffer.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl Serialize for u64 {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        (*self as i64).serialize(out)
    }
}

impl Serialize for f64 {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        let s = format!("{}", self);
        out.buffer.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl Serialize for Counter {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        self.get().serialize(out)
    }
}

impl Serialize for Gauge {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        self.get().serialize(out)
    }
}

impl Serialize for Histogram {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("sum", &(self.sum_ns() as f64 / 1_000_000_000.0))?;
            obj.field("count", &self.count())?;
            obj.nested("buckets", |obj| {
                let mut cumulative = 0u64;
                for (i, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
                    cumulative += self.bucket(i);
                    let key = format!("{}", *bound as f64 / 1_000_000_000.0);
                    obj.field(&key, &cumulative)?;
                }
                obj.field("+Inf", &self.count())?;
                Ok(())
            })?;
            Ok(())
        })
    }
}

impl Serialize for OperationMetrics {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("total", &*self.total.borrow())?;
            obj.field("duration", &*self.duration.borrow())?;
            obj.field("errors", &*self.errors.borrow())?;
            obj.field(
                "last_success_timestamp",
                &*self.last_success_timestamp.borrow(),
            )?;
            Ok(())
        })
    }
}

impl Serialize for HttpMetrics {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("requests_total", &self.requests_total)?;
            obj.field("request_duration_seconds", &self.request_duration)?;
            obj.field("request_duration_api_seconds", &self.api_duration)?;
            obj.field(
                "request_duration_static_seconds",
                &self.static_asset_duration,
            )?;
            obj.field(
                "request_duration_template_seconds",
                &self.template_page_duration,
            )?;
            obj.nested("responses", |obj| {
                obj.field("2xx", &self.responses_2xx_total)?;
                obj.field("3xx", &self.responses_3xx_total)?;
                obj.field("4xx", &self.responses_4xx_total)?;
                obj.field("5xx", &self.responses_5xx_total)?;
                Ok(())
            })?;
            obj.field("request_body_bytes_total", &self.request_body_bytes_total)?;
            obj.field("response_body_bytes_total", &self.response_body_bytes_total)?;
            Ok(())
        })
    }
}

impl Serialize for ConnectionMetrics {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("accepted_total", &self.accepted_total)?;
            obj.field("active", &self.active)?;
            obj.field("closed_total", &self.closed_total)?;
            obj.field("accept_errors_total", &self.accept_errors_total)?;
            obj.field("read_errors_total", &self.read_errors_total)?;
            obj.field("write_errors_total", &self.write_errors_total)?;
            obj.field("timeout_errors_total", &self.timeout_errors_total)?;
            obj.field("connection_duration_seconds", &self.connection_duration)?;
            obj.field("reqeued_total", &self.reqeue_count)?;
            obj.field("requeues_per_connection", &self.requeues_per_connection)?;
            Ok(())
        })
    }
}

impl Serialize for RenderingMetrics {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("render_duration_seconds", &self.render_duration)?;
            obj.field("hits_total", &self.template_cache_hits)?;
            obj.field("misses_total", &self.template_cache_misses)?;
            Ok(())
        })
    }
}

impl Serialize for RateLimiterMetrics {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("checks_total", &self.checks_total)?;
            obj.field("rejections_total", &self.rejections_total)?;
            obj.field("ip_buckets", &self.ip_buckets)?;
            obj.field("path_buckets", &self.path_buckets)?;
            obj.field("gc", &self.gc)?;
            obj.field("gc_buckets_removed_total", &self.gc_buckets_removed_total)?;
            Ok(())
        })
    }
}

impl Serialize for DatabaseMetrics {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|obj| {
            obj.field("queries_total", &self.queries_total)?;
            obj.field("query_duration", &self.query_duration)?;
            obj.field("errors_total", &self.errors_total)?;
            obj.field("sync", &self.sync)?;
            obj.field("sync_bytes_total", &self.sync_bytes_total)?;
            obj.field("sync_pending_changes", &self.sync_pending_changes)?;
            obj.field("db_size_bytes", &self.db_size_bytes)?;
            Ok(())
        })
    }
}
