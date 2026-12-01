use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const STAGES: [&str; 10] = [
    "client-ip",
    "request-limits",
    "rate-limit",
    "ip-filter",
    "reputation",
    "ip-share",
    "rule-engine",
    "crawler",
    "maintenance",
    "challenge",
];
const BUCKETS: [f64; 12] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0,
];
const INGRESS_BUCKETS: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0,
];

struct IngressMetrics {
    active_requests: AtomicU64,
    active_connections: AtomicU64,
    request_limit: AtomicU64,
    connection_limit: AtomicU64,
    responses: [AtomicU64; 5],
    admission_rejected: AtomicU64,
    duration_buckets: [AtomicU64; 13],
    duration_count: AtomicU64,
    duration_nanos: AtomicU64,
}

impl IngressMetrics {
    const fn new() -> Self {
        Self {
            active_requests: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            request_limit: AtomicU64::new(0),
            connection_limit: AtomicU64::new(0),
            responses: [const { AtomicU64::new(0) }; 5],
            admission_rejected: AtomicU64::new(0),
            duration_buckets: [const { AtomicU64::new(0) }; 13],
            duration_count: AtomicU64::new(0),
            duration_nanos: AtomicU64::new(0),
        }
    }
}

static INGRESS: IngressMetrics = IngressMetrics::new();

pub fn configure_ingress(request_limit: usize, connection_limit: usize) {
    INGRESS
        .request_limit
        .store(request_limit as u64, Ordering::Relaxed);
    INGRESS
        .connection_limit
        .store(connection_limit as u64, Ordering::Relaxed);
}

pub struct RequestGuard;

pub fn request_started() -> RequestGuard {
    INGRESS.active_requests.fetch_add(1, Ordering::Relaxed);
    RequestGuard
}

impl RequestGuard {
    pub fn finish(self, status: u16, elapsed: Duration) {
        if let Some(counter) = status
            .checked_div(100)
            .and_then(|class| class.checked_sub(1))
            .and_then(|index| INGRESS.responses.get(index as usize))
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        INGRESS.duration_count.fetch_add(1, Ordering::Relaxed);
        INGRESS.duration_nanos.fetch_add(
            elapsed.as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        let bucket = INGRESS_BUCKETS
            .iter()
            .position(|upper| elapsed.as_secs_f64() <= *upper)
            .unwrap_or(INGRESS_BUCKETS.len());
        INGRESS.duration_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        INGRESS.active_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn request_admission_rejected() {
    INGRESS.admission_rejected.fetch_add(1, Ordering::Relaxed);
}

pub struct ConnectionGuard;

impl ConnectionGuard {
    pub fn opened() -> Self {
        INGRESS.active_connections.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        INGRESS.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

struct StageMetrics {
    buckets: [AtomicU64; 13],
    count: AtomicU64,
    errors: AtomicU64,
    blocked: AtomicU64,
    sum_nanos: AtomicU64,
}

impl StageMetrics {
    const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; 13],
            count: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }
}

static METRICS: [StageMetrics; STAGES.len()] = [const { StageMetrics::new() }; STAGES.len()];

pub fn observe(stage: &str, elapsed: Duration, failed: bool) {
    let Some(index) = STAGES.iter().position(|candidate| *candidate == stage) else {
        return;
    };
    let metrics = &METRICS[index];
    metrics.count.fetch_add(1, Ordering::Relaxed);
    metrics.sum_nanos.fetch_add(
        elapsed.as_nanos().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    if failed {
        metrics.errors.fetch_add(1, Ordering::Relaxed);
    }
    let seconds = elapsed.as_secs_f64();
    let bucket = BUCKETS
        .iter()
        .position(|upper| seconds <= *upper)
        .unwrap_or(BUCKETS.len());
    metrics.buckets[bucket].fetch_add(1, Ordering::Relaxed);
}

pub fn block(stage: &str) {
    if let Some(index) = STAGES.iter().position(|candidate| *candidate == stage) {
        METRICS[index].blocked.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn render() -> String {
    let mut output = String::new();
    output.push_str("# HELP waf_ingress_responses_total Responses by status class.\n");
    output.push_str("# TYPE waf_ingress_responses_total counter\n");
    for (index, counter) in INGRESS.responses.iter().enumerate() {
        output.push_str(&format!(
            "waf_ingress_responses_total{{status_class=\"{}xx\"}} {}\n",
            index + 1,
            counter.load(Ordering::Relaxed)
        ));
    }
    output.push_str("# HELP waf_ingress_request_admission_rejected_total Requests rejected at the concurrency limit.\n");
    output.push_str("# TYPE waf_ingress_request_admission_rejected_total counter\n");
    output.push_str(&format!(
        "waf_ingress_request_admission_rejected_total{{reason=\"request_limit\"}} {}\n",
        INGRESS.admission_rejected.load(Ordering::Relaxed)
    ));
    output.push_str("# HELP waf_ingress_active_requests Requests currently being processed through response headers.\n");
    output.push_str("# TYPE waf_ingress_active_requests gauge\n");
    output.push_str(&format!(
        "waf_ingress_active_requests {}\n",
        INGRESS.active_requests.load(Ordering::Relaxed)
    ));
    output.push_str("# HELP waf_ingress_active_connections Open ingress connections.\n");
    output.push_str("# TYPE waf_ingress_active_connections gauge\n");
    output.push_str(&format!(
        "waf_ingress_active_connections {}\n",
        INGRESS.active_connections.load(Ordering::Relaxed)
    ));
    output.push_str("# HELP waf_ingress_limit Configured ingress concurrency limit.\n");
    output.push_str("# TYPE waf_ingress_limit gauge\n");
    output.push_str(&format!(
        "waf_ingress_limit{{resource=\"requests\"}} {}\n",
        INGRESS.request_limit.load(Ordering::Relaxed)
    ));
    output.push_str(&format!(
        "waf_ingress_limit{{resource=\"connections\"}} {}\n",
        INGRESS.connection_limit.load(Ordering::Relaxed)
    ));
    output.push_str(
        "# HELP waf_ingress_request_duration_seconds Time to produce response headers.\n",
    );
    output.push_str("# TYPE waf_ingress_request_duration_seconds histogram\n");
    let mut cumulative = 0;
    for (index, upper) in INGRESS_BUCKETS.iter().enumerate() {
        cumulative += INGRESS.duration_buckets[index].load(Ordering::Relaxed);
        output.push_str(&format!(
            "waf_ingress_request_duration_seconds_bucket{{le=\"{upper}\"}} {cumulative}\n"
        ));
    }
    cumulative += INGRESS.duration_buckets[INGRESS_BUCKETS.len()].load(Ordering::Relaxed);
    output.push_str(&format!(
        "waf_ingress_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}\n"
    ));
    output.push_str(&format!(
        "waf_ingress_request_duration_seconds_sum {}\n",
        INGRESS.duration_nanos.load(Ordering::Relaxed) as f64 / 1e9
    ));
    output.push_str(&format!(
        "waf_ingress_request_duration_seconds_count {}\n",
        INGRESS.duration_count.load(Ordering::Relaxed)
    ));
    output.push_str("# HELP waf_proxy_stage_duration_seconds RPC latency per protection stage.\n");
    output.push_str("# TYPE waf_proxy_stage_duration_seconds histogram\n");
    for (name, metrics) in STAGES.iter().zip(&METRICS) {
        let mut cumulative = 0;
        for (index, upper) in BUCKETS.iter().enumerate() {
            cumulative += metrics.buckets[index].load(Ordering::Relaxed);
            output.push_str(&format!(
                "waf_proxy_stage_duration_seconds_bucket{{stage=\"{name}\",le=\"{upper}\"}} {cumulative}\n"
            ));
        }
        cumulative += metrics.buckets[BUCKETS.len()].load(Ordering::Relaxed);
        output.push_str(&format!(
            "waf_proxy_stage_duration_seconds_bucket{{stage=\"{name}\",le=\"+Inf\"}} {cumulative}\n"
        ));
        let sum = metrics.sum_nanos.load(Ordering::Relaxed) as f64 / 1e9;
        output.push_str(&format!(
            "waf_proxy_stage_duration_seconds_sum{{stage=\"{name}\"}} {sum}\n"
        ));
        output.push_str(&format!(
            "waf_proxy_stage_duration_seconds_count{{stage=\"{name}\"}} {}\n",
            metrics.count.load(Ordering::Relaxed)
        ));
    }
    output.push_str("# HELP waf_proxy_stage_errors_total Failed RPCs per stage; each one fails the request closed.\n");
    output.push_str("# TYPE waf_proxy_stage_errors_total counter\n");
    for (name, metrics) in STAGES.iter().zip(&METRICS) {
        output.push_str(&format!(
            "waf_proxy_stage_errors_total{{stage=\"{name}\"}} {}\n",
            metrics.errors.load(Ordering::Relaxed)
        ));
    }
    output.push_str("# HELP waf_proxy_blocked_total Requests rejected, by deciding stage.\n");
    output.push_str("# TYPE waf_proxy_blocked_total counter\n");
    for (name, metrics) in STAGES.iter().zip(&METRICS) {
        output.push_str(&format!(
            "waf_proxy_blocked_total{{stage=\"{name}\"}} {}\n",
            metrics.blocked.load(Ordering::Relaxed)
        ));
    }
    output
}
