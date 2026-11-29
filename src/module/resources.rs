use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Resources {
    #[serde(deserialize_with = "super::null_i64")]
    pub process_id: i64,
    #[serde(deserialize_with = "super::null_default")]
    pub cpu_seconds: f64,
    #[serde(deserialize_with = "super::null_default")]
    pub resident_bytes: u64,
    #[serde(deserialize_with = "super::null_bool")]
    pub available: bool,
}

#[derive(Default)]
struct Sample {
    cpu_seconds: f64,
    resident_bytes: u64,
    available: bool,
}

pub fn process_resources() -> Resources {
    let sample = sample();
    Resources {
        process_id: i64::from(std::process::id()),
        cpu_seconds: sample.cpu_seconds,
        resident_bytes: sample.resident_bytes,
        available: sample.available,
    }
}

#[cfg(target_os = "linux")]
fn sample() -> Sample {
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
        return Sample::default();
    }
    let Some(stat) = std::fs::read_to_string("/proc/self/stat").ok() else {
        return Sample::default();
    };
    let Some(fields) = stat
        .rsplit_once(')')
        .map(|(_, fields)| fields.split_whitespace().take(22).collect::<Vec<_>>())
    else {
        return Sample::default();
    };
    let Some(user) = fields.get(11).and_then(|field| field.parse::<u64>().ok()) else {
        return Sample::default();
    };
    let Some(kernel) = fields.get(12).and_then(|field| field.parse::<u64>().ok()) else {
        return Sample::default();
    };
    let Some(rss) = fields.get(21).and_then(|field| field.parse::<u64>().ok()) else {
        return Sample::default();
    };
    Sample {
        cpu_seconds: (user as f64 + kernel as f64) / ticks as f64,
        resident_bytes: rss.wrapping_mul(page as u64),
        available: true,
    }
}

#[cfg(windows)]
fn sample() -> Sample {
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
    let ticks =
        |value: FILETIME| (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime);
    // The pseudo-handle needs no close. All output pointers refer to writable stack values.
    unsafe {
        let process = GetCurrentProcess();
        if GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) == 0 {
            return Sample::default();
        }
        let cpu_seconds = (ticks(kernel) + ticks(user)) as f64 / 1e7;
        if GetProcessMemoryInfo(
            process,
            &mut memory,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ) == 0
        {
            return Sample {
                cpu_seconds,
                ..Sample::default()
            };
        }
        Sample {
            cpu_seconds,
            resident_bytes: memory.WorkingSetSize as u64,
            available: true,
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn sample() -> Sample {
    Sample::default()
}
