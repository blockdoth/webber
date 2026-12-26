use std::{
    cell::RefCell,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct Counter(u64);

impl Counter {
    pub const fn new() -> Self {
        Self(0)
    }

    pub fn inc(&mut self) {
        self.0 += 1;
    }

    pub fn add(&mut self, value: u64) {
        self.0 += value;
    }

    pub fn get(&self) -> u64 {
        self.0
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct Gauge(i64);

impl Gauge {
    pub const fn new() -> Self {
        Self(0)
    }

    pub const fn new_at(init: i64) -> Self {
        Self(init)
    }

    pub fn set(&mut self, value: i64) {
        self.0 = value;
    }

    pub fn inc(&mut self) {
        self.0 += 1;
    }

    pub fn dec(&mut self) {
        self.0 -= 1;
    }

    pub fn get(&self) -> i64 {
        self.0
    }
}

impl Default for Gauge {
    fn default() -> Self {
        Self::new()
    }
}

pub const HISTOGRAM_BUCKETS: [u64; 12] = [
    500_000,       // 0.0005s
    1_000_000,     // 0.001s
    2_500_000,     // 0.0025s
    5_000_000,     // 0.005s
    10_000_000,    // 0.01s
    25_000_000,    // 0.025s
    50_000_000,    // 0.05s
    100_000_000,   // 0.1s
    250_000_000,   // 0.25s
    500_000_000,   // 0.5s
    1_000_000_000, // 1s
    5_000_000_000, // 5s
];

#[derive(Debug, Clone)]
pub struct Histogram {
    buckets: [u64; 13],
    count: u64,
    sum_ns: u64,
}

impl Histogram {
    pub const fn new() -> Self {
        Self {
            buckets: [0; 13],
            count: 0,
            sum_ns: 0,
        }
    }

    pub fn observe(&mut self, duration: Duration) {
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;

        let index = HISTOGRAM_BUCKETS
            .iter()
            .position(|&bound| nanos <= bound)
            .unwrap_or(HISTOGRAM_BUCKETS.len());

        self.buckets[index] += 1;
        self.count += 1;
        self.sum_ns = self.sum_ns.saturating_add(nanos);
    }
    pub fn bucket(&self, index: usize) -> u64 {
        self.buckets[index]
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn sum_ns(&self) -> u64 {
        self.sum_ns
    }
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct OperationMetrics {
    pub total: RefCell<Counter>,
    pub duration: RefCell<Histogram>,
    pub errors: RefCell<Counter>,
    pub last_success_timestamp: RefCell<Gauge>,
}

impl OperationMetrics {
    pub const fn new() -> Self {
        Self {
            total: RefCell::new(Counter::new()),
            duration: RefCell::new(Histogram::new()),
            errors: RefCell::new(Counter::new()),
            last_success_timestamp: RefCell::new(Gauge::new()),
        }
    }
    pub fn start(&self) -> OperationGuard<'_> {
        self.total.borrow_mut().inc();
        OperationGuard {
            metrics: self,
            start: Instant::now(),
            completed: false,
        }
    }

    pub fn observe_fail(&mut self, duration: Duration) {
        self.duration.borrow_mut().observe(duration);
        self.total.borrow_mut().inc();
        self.errors.borrow_mut().inc();
    }
    pub fn observe_succes(&mut self, duration: Duration) {
        self.duration.borrow_mut().observe(duration);
        self.total.borrow_mut().inc();
        self.last_success_timestamp.borrow_mut().set(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        );
    }
}

impl Default for OperationMetrics {
    fn default() -> Self {
        Self::new()
    }
}

pub struct OperationGuard<'a> {
    metrics: &'a OperationMetrics,
    start: Instant,
    completed: bool,
}

impl OperationGuard<'_> {
    pub fn success(mut self) -> Duration {
        let elapsed = self.start.elapsed();

        self.metrics.duration.borrow_mut().observe(elapsed);
        self.metrics.last_success_timestamp.borrow_mut().set(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        );

        self.completed = true;
        elapsed
    }
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.metrics.errors.borrow_mut().inc();
            self.metrics
                .duration
                .borrow_mut()
                .observe(self.start.elapsed());
        }
    }
}
