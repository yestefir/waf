use super::*;

#[test]
fn clean_traffic_can_raise_gear_after_baseline_warmup() {
    let config = Config {
        window_seconds: 5,
        min_baseline_rps: 2.0,
        ..Config::default()
    };
    let monitor = Monitor::new(0, &config);
    let start = monitor.started;
    for now in (0..7_000_000_000).step_by(config.eval_interval_ms as usize * 1_000_000) {
        monitor.evaluate_at(now, start + Duration::from_nanos(now as u64), &config);
    }
    assert!(monitor.state.lock().expect("adaptive site").evals >= WARMUP);
    for _ in 0..120 {
        monitor.record_at(
            7_000_000_000,
            start + Duration::from_secs(7),
            false,
            None,
            &config,
        );
    }
    monitor.evaluate_at(7_100_000_000, start + Duration::from_millis(7_100), &config);
    let state = monitor.state.lock().expect("adaptive site");
    assert_eq!(state.gear, 3);
    assert_eq!(state.window.blocked, 0);
    assert_eq!(
        state.reason,
        "traffic 24 req/s is 12.0x the 2 req/s baseline"
    );
}
