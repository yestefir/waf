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
    output.push_str("# HELP waf_proxy_stage_errors_total Failed RPCs per stage; each one fails the request closed (ip-share fails open).\n");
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
