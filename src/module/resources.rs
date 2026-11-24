use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Resources {
    process_id: u32,
    cpu_seconds: f64,
    resident_bytes: u64,
    available: bool,
}

pub(super) fn snapshot() -> Resources {
    let sample = sample();
    let (cpu_seconds, resident_bytes) = sample.unwrap_or_default();
    Resources {
        process_id: std::process::id(),
        cpu_seconds,
        resident_bytes,
        available: sample.is_some(),
    }
}

#[cfg(target_os = "linux")]
fn sample() -> Option<(f64, u64)> {
    use std::sync::LazyLock;

    static SYSTEM: LazyLock<(libc::c_long, libc::c_long)> = LazyLock::new(|| {
        // sysconf takes a constant and returns the value without touching Rust memory.
        unsafe {
            (
                libc::sysconf(libc::_SC_CLK_TCK),
                libc::sysconf(libc::_SC_PAGESIZE),
            )
        }
    });
    let &(ticks, page) = &*SYSTEM;
    if ticks <= 0 || page <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let fields: Vec<_> = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .take(22)
        .collect();
    let user: u64 = fields.get(11)?.parse().ok()?;
    let kernel: u64 = fields.get(12)?.parse().ok()?;
    let rss: u64 = fields.get(21)?.parse().ok()?;
    Some((
        (user + kernel) as f64 / ticks as f64,
        rss.checked_mul(page as u64)?,
    ))
}

#[cfg(windows)]
fn sample() -> Option<(f64, u64)> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
    };

    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // The pseudo-handle needs no close. All output pointers refer to writable stack values.
    unsafe {
        let process = GetCurrentProcess();
        if GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) == 0
            || GetProcessMemoryInfo(
                process,
                &mut memory,
                size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ) == 0
        {
            return None;
        }
    }
    let ticks =
        |value: FILETIME| (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime);
    Some((
        (ticks(kernel) + ticks(user)) as f64 / 1e7,
        memory.WorkingSetSize as u64,
    ))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn sample() -> Option<(f64, u64)> {
    None
}
