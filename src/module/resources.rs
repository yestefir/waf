use std::fmt;

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor},
};
use serde_json::value::RawValue;

#[derive(Default, Serialize)]
pub struct Resources {
    pub process_id: i64,
    pub cpu_seconds: f64,
    pub resident_bytes: u64,
    pub available: bool,
}

impl<'de> Deserialize<'de> for Resources {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ResourcesVisitor;

        impl<'de> Visitor<'de> for ResourcesVisitor {
            type Value = Resources;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module resources object")
            }

            fn visit_unit<E>(self) -> Result<Resources, E>
            where
                E: serde::de::Error,
            {
                Ok(Resources::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Resources, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut resources = Resources::default();
                while let Some(key) = map.next_key::<String>()? {
                    if super::go_json_field_eq(&key, "process_id") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut resources.process_id,
                        )?;
                    } else if super::go_json_field_eq(&key, "cpu_seconds") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut resources.cpu_seconds,
                        )?;
                    } else if super::go_json_field_eq(&key, "resident_bytes") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut resources.resident_bytes,
                        )?;
                    } else if super::go_json_field_eq(&key, "available") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut resources.available,
                        )?;
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(resources)
            }
        }

        deserializer.deserialize_any(ResourcesVisitor)
    }
}

fn decode_field<E, T>(raw: &RawValue, value: &mut T) -> Result<(), E>
where
    E: serde::de::Error,
    T: serde::de::DeserializeOwned,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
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
    use std::{process::Command, sync::LazyLock};

    static CLOCK_TICKS: LazyLock<f64> = LazyLock::new(|| {
        {
            let output = Command::new("getconf").arg("CLK_TCK").output().ok()?;
            if !output.status.success() {
                return None;
            }
            std::str::from_utf8(&output.stdout)
                .ok()?
                .trim()
                .parse::<f64>()
                .ok()
        }
        .unwrap_or_default()
    });
    static PAGE_SIZE: LazyLock<libc::c_long> =
        LazyLock::new(|| unsafe { libc::sysconf(libc::_SC_PAGESIZE) });
    let ticks = *CLOCK_TICKS;
    let page = *PAGE_SIZE;
    if ticks <= 0.0 || page <= 0 {
        return Sample::default();
    }
    let Some(stat) = std::fs::read("/proc/self/stat").ok() else {
        return Sample::default();
    };
    let Some(fields) = stat.iter().rposition(|&byte| byte == b')').map(|end| {
        stat[end + 1..]
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty())
            .take(22)
            .collect::<Vec<_>>()
    }) else {
        return Sample::default();
    };
    let Some(user) = fields
        .get(11)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.parse::<f64>().ok())
    else {
        return Sample::default();
    };
    let Some(kernel) = fields
        .get(12)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.parse::<f64>().ok())
    else {
        return Sample::default();
    };
    let Some(rss) = fields
        .get(21)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.parse::<u64>().ok())
    else {
        return Sample::default();
    };
    Sample {
        cpu_seconds: (user + kernel) / ticks,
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
