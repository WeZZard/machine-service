//! Host telemetry sampling, isolation modes, and test-build telemetry seams
//! (`docs/arch/isolation-and-admission.md`, IA-2 and IA-3; DC-359).
//!
//! Production instances read Darwin kernel metrics directly via Mach, sysctl,
//! libSystem notify state, and IOKit without spawning external tools. Isolated
//! test builds (`service_layout::test_build::is_isolated()`) read optional
//! overrides from `MACHINE_SERVICE_TEST_TELEMETRY` and default to deterministic
//! nominal idle metrics when the file is absent.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::config::unix_now;

/// Test-build-only JSON file overriding telemetry and optional host resource
/// budgets (`logical_cpus`, `memory_mb`).
pub const TEST_TELEMETRY_VARIABLE: &str = "MACHINE_SERVICE_TEST_TELEMETRY";

/// Maximum host CPU busy percentage allowed for an `exclusive` acquisition
/// (`IA-3`). Values at or above this threshold fail with `TELEMETRY_UNHEALTHY`.
pub const EXCLUSIVE_MAX_CPU_BUSY_PCT: f64 = 35.0;

/// Host isolation mode requested on `POST /acquire` (`IA-3`, DC-359).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IsolationMode {
    /// Sibling leases may coexist within host CPU and memory budgets.
    #[default]
    Shared,
    /// Whole-host lock blocking all sibling virtual and durable leases and
    /// requiring healthy host telemetry and an idle CI runner.
    Exclusive,
}

impl IsolationMode {
    /// Wire string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            IsolationMode::Shared => "shared",
            IsolationMode::Exclusive => "exclusive",
        }
    }

    /// Parse `isolation` from a JSON request body. Omitted or `null` defaults
    /// to [`IsolationMode::Shared`].
    pub fn parse_json(value: Option<&Value>) -> Result<Self, String> {
        match value {
            None | Some(Value::Null) => Ok(IsolationMode::Shared),
            Some(Value::String(text)) if text == "shared" => Ok(IsolationMode::Shared),
            Some(Value::String(text)) if text == "exclusive" => Ok(IsolationMode::Exclusive),
            Some(_) => Err("isolation must be shared or exclusive".to_string()),
        }
    }

    /// Read the host isolation mode from a stored lease record.
    ///
    /// Virtual records store it under `host_isolation` (avoiding collision with
    /// the network-egress verification object at `isolation`), while durable
    /// records store it under `isolation`. Older records without either field
    /// default to [`IsolationMode::Shared`].
    pub fn of_record(record: &Value) -> Self {
        let mode = record
            .get("host_isolation")
            .and_then(Value::as_str)
            .or_else(|| record.get("isolation").and_then(Value::as_str));
        match mode {
            Some("exclusive") => IsolationMode::Exclusive,
            _ => IsolationMode::Shared,
        }
    }
}

/// Parse optional `allow_control` boolean from a `POST /acquire` body.
pub fn parse_allow_control(value: Option<&Value>) -> Result<bool, String> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err("allow_control must be a boolean".to_string()),
    }
}

/// Snapshot of host-level contention metrics published on `GET /machines`
/// (`IA-2`).
#[derive(Debug, Clone, PartialEq)]
pub struct HostTelemetry {
    /// Recent host CPU busy percentage (`0.0..=100.0`), or `None` when unknown.
    pub cpu_busy_pct: Option<f64>,
    /// Memory pressure (`"normal"`, `"warn"`, or `"critical"`), or `None`.
    pub memory_pressure: Option<String>,
    /// Thermal pressure (`"nominal"`, `"fair"`, `"serious"`, or `"critical"`),
    /// or `None`.
    pub thermal_state: Option<String>,
    /// Seconds since last HID input event, or `None`.
    pub hid_idle_seconds: Option<f64>,
    /// Whether the host CI runner currently has an active worker process.
    pub ci_runner_busy: bool,
    /// RFC 3339 UTC timestamp when this snapshot was sampled.
    pub sampled_at: String,
}

impl HostTelemetry {
    /// Deterministic healthy idle telemetry used when a test host does not
    /// inject custom telemetry.
    pub fn nominal_idle(ci_runner_busy: bool) -> Self {
        Self {
            cpu_busy_pct: Some(5.0),
            memory_pressure: Some("normal".to_string()),
            thermal_state: Some("nominal".to_string()),
            hid_idle_seconds: Some(120.0),
            ci_runner_busy,
            sampled_at: format_rfc3339_utc(unix_now()),
        }
    }

    /// Serialize to the wire JSON shape of `GET /machines` (`IA-2`).
    pub fn to_json(&self) -> Value {
        json!({
            "cpu_busy_pct": self.cpu_busy_pct,
            "memory_pressure": self.memory_pressure,
            "thermal_state": self.thermal_state,
            "hid_idle_seconds": self.hid_idle_seconds,
            "ci_runner_busy": self.ci_runner_busy,
            "sampled_at": self.sampled_at,
        })
    }

    /// If any telemetry metric violates the `exclusive` admission guardrail
    /// (`IA-3`), return a concise diagnostic describing every violation.
    /// Unknown (`None`) metrics never trigger a refusal (`MM-3`).
    pub fn exclusive_unhealthy_reason(&self) -> Option<String> {
        let mut reasons = Vec::new();
        if let Some(cpu) = self.cpu_busy_pct {
            if cpu >= EXCLUSIVE_MAX_CPU_BUSY_PCT {
                reasons.push(format!(
                    "cpu_busy_pct={cpu:.1}% >= {EXCLUSIVE_MAX_CPU_BUSY_PCT:.1}%"
                ));
            }
        }
        if let Some(pressure) = self.memory_pressure.as_deref() {
            if matches!(pressure, "warn" | "critical") {
                reasons.push(format!("memory_pressure={pressure}"));
            }
        }
        if let Some(thermal) = self.thermal_state.as_deref() {
            if matches!(thermal, "serious" | "critical") {
                reasons.push(format!("thermal_state={thermal}"));
            }
        }
        (!reasons.is_empty()).then(|| reasons.join(", "))
    }
}

/// Format Unix seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(unix_s: f64) -> String {
    let secs = if unix_s.is_finite() {
        unix_s.floor() as libc::time_t
    } else {
        0
    };
    // SAFETY: `gmtime_r` writes into caller-owned `tm`; `strftime` writes into
    // a fixed NUL-terminated buffer.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::gmtime_r(&secs, &mut tm).is_null() {
            return "1970-01-01T00:00:00Z".to_string();
        }
        let mut buf = [0 as libc::c_char; 32];
        let fmt = c"%Y-%m-%dT%H:%M:%SZ";
        let n = libc::strftime(buf.as_mut_ptr(), buf.len(), fmt.as_ptr(), &tm);
        if n == 0 {
            return "1970-01-01T00:00:00Z".to_string();
        }
        let bytes: Vec<u8> = buf[..n].iter().map(|b| *b as u8).collect();
        String::from_utf8(bytes).unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
    }
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn read_test_fixture() -> Option<Value> {
    if !service_layout::test_build::is_isolated() {
        return None;
    }
    let path = service_layout::test_build::seam(TEST_TELEMETRY_VARIABLE)?;
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Optional host resource budget override `(logical_cpus, memory_mb)` from
/// `MACHINE_SERVICE_TEST_TELEMETRY` in isolated test builds.
pub fn test_resource_budget() -> Option<(i64, i64)> {
    let fixture = read_test_fixture()?;
    let cpus = fixture.get("logical_cpus").and_then(Value::as_i64);
    let mem = fixture.get("memory_mb").and_then(Value::as_i64);
    if cpus.is_none() && mem.is_none() {
        return None;
    }
    let (hw_cpus, hw_mem) = host_hw_resources();
    Some((cpus.unwrap_or(hw_cpus).max(1), mem.unwrap_or(hw_mem).max(1)))
}

/// Sample host telemetry for this instance (`IA-2`).
///
/// In isolated test builds (`service_layout::test_build::is_isolated()`),
/// returns nominal idle telemetry merged with any fields present in
/// `MACHINE_SERVICE_TEST_TELEMETRY`. In production builds, reads live Darwin
/// kernel metrics without spawning external tools.
pub fn sample(ci_root: &Path, uid: u32) -> HostTelemetry {
    let default_ci_busy = crate::durable::capabilities::ci_runner(ci_root, uid)["busy"]
        .as_bool()
        .unwrap_or(false);

    if service_layout::test_build::is_isolated() {
        let mut out = HostTelemetry::nominal_idle(default_ci_busy);
        if let Some(fixture) = read_test_fixture() {
            if let Some(obj) = fixture.as_object() {
                if let Some(v) = obj.get("cpu_busy_pct") {
                    out.cpu_busy_pct = v.as_f64().map(round1);
                }
                if let Some(v) = obj.get("memory_pressure") {
                    out.memory_pressure = v.as_str().map(str::to_string);
                }
                if let Some(v) = obj.get("thermal_state") {
                    out.thermal_state = v.as_str().map(str::to_string);
                }
                if let Some(v) = obj.get("hid_idle_seconds") {
                    out.hid_idle_seconds = v.as_f64().map(round1);
                }
                if let Some(v) = obj.get("ci_runner_busy").and_then(Value::as_bool) {
                    out.ci_runner_busy = v;
                }
                if let Some(v) = obj.get("sampled_at").and_then(Value::as_str) {
                    out.sampled_at = v.to_string();
                }
            }
        }
        return out;
    }

    sample_live_kernel_telemetry(default_ci_busy)
}

/// Read live Darwin kernel telemetry directly without spawning subprocesses.
pub fn sample_live_kernel_telemetry(ci_runner_busy: bool) -> HostTelemetry {
    HostTelemetry {
        cpu_busy_pct: sample_cpu_busy_pct(),
        memory_pressure: sample_memory_pressure(),
        thermal_state: sample_thermal_state(),
        hid_idle_seconds: sample_hid_idle_seconds(),
        ci_runner_busy,
        sampled_at: format_rfc3339_utc(unix_now()),
    }
}

/// Read host total logical CPUs and memory in MiB via `sysctl`.
pub fn host_hw_resources() -> (i64, i64) {
    let cpus = sysctl_u64("hw.ncpu").unwrap_or(1) as i64;
    let mem_bytes = sysctl_u64("hw.memsize").unwrap_or(1024 * 1024 * 1024);
    let mem_mb = (mem_bytes / (1024 * 1024)).max(1) as i64;
    (cpus.max(1), mem_mb)
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut value: u64 = 0;
    let mut size: libc::size_t = std::mem::size_of::<u64>();
    // SAFETY: `value` is writable for `size` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            (&mut value as *mut u64).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    match (rc, size) {
        (0, 8) => Some(value),
        (0, 4) => Some(value & 0xffff_ffff),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn read_cpu_ticks() -> Option<[u32; 4]> {
    const HOST_CPU_LOAD_INFO: i32 = 3;
    const HOST_CPU_LOAD_INFO_COUNT: u32 = 4;
    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_out_cnt: *mut u32,
        ) -> i32;
    }
    let mut ticks = [0u32; 4];
    let mut count = HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: `ticks` is a 4-word buffer matching `HOST_CPU_LOAD_INFO_COUNT`.
    let rc = unsafe {
        host_statistics(
            mach_host_self(),
            HOST_CPU_LOAD_INFO,
            ticks.as_mut_ptr().cast(),
            &mut count,
        )
    };
    (rc == 0 && count == HOST_CPU_LOAD_INFO_COUNT).then_some(ticks)
}

#[cfg(not(target_os = "macos"))]
fn read_cpu_ticks() -> Option<[u32; 4]> {
    None
}

fn cpu_pct_from_delta(prev: [u32; 4], curr: [u32; 4]) -> Option<f64> {
    // CPU_STATE_USER=0, CPU_STATE_SYSTEM=1, CPU_STATE_IDLE=2, CPU_STATE_NICE=3
    let d_user = curr[0].wrapping_sub(prev[0]) as u64;
    let d_sys = curr[1].wrapping_sub(prev[1]) as u64;
    let d_idle = curr[2].wrapping_sub(prev[2]) as u64;
    let d_nice = curr[3].wrapping_sub(prev[3]) as u64;
    let total = d_user + d_sys + d_idle + d_nice;
    if total == 0 {
        return None;
    }
    let busy = (d_user + d_sys + d_nice) as f64 / total as f64 * 100.0;
    Some(round1(busy.clamp(0.0, 100.0)))
}

struct CpuSampleState {
    at: Instant,
    ticks: [u32; 4],
    cached_pct: f64,
}

static CPU_SAMPLE: Mutex<Option<CpuSampleState>> = Mutex::new(None);

fn sample_cpu_busy_pct() -> Option<f64> {
    let mut guard = CPU_SAMPLE.lock().ok()?;
    let now = Instant::now();
    if let Some(state) = guard.as_mut() {
        if now.duration_since(state.at) < Duration::from_millis(250) {
            return Some(state.cached_pct);
        }
        let curr = read_cpu_ticks()?;
        let pct = cpu_pct_from_delta(state.ticks, curr).unwrap_or(state.cached_pct);
        state.at = now;
        state.ticks = curr;
        state.cached_pct = pct;
        return Some(pct);
    }
    let first = read_cpu_ticks()?;
    std::thread::sleep(Duration::from_millis(50));
    let second = read_cpu_ticks()?;
    let pct = cpu_pct_from_delta(first, second).unwrap_or(0.0);
    *guard = Some(CpuSampleState {
        at: Instant::now(),
        ticks: second,
        cached_pct: pct,
    });
    Some(pct)
}

#[cfg(target_os = "macos")]
fn sample_memory_pressure() -> Option<String> {
    match sysctl_u64("kern.memorystatus_vm_pressure_level")? {
        1 => Some("normal".to_string()),
        2 => Some("warn".to_string()),
        4 => Some("critical".to_string()),
        _ => None,
    }
}

#[cfg(not(target_os = "macos"))]
fn sample_memory_pressure() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn sample_thermal_state() -> Option<String> {
    extern "C" {
        fn notify_register_check(name: *const libc::c_char, out_token: *mut libc::c_int) -> u32;
        fn notify_get_state(token: libc::c_int, state64: *mut u64) -> u32;
        fn notify_cancel(token: libc::c_int) -> u32;
    }
    let mut token: libc::c_int = 0;
    // SAFETY: static NUL-terminated notification name and stack-owned outputs.
    let rc1 = unsafe {
        notify_register_check(
            c"com.apple.system.thermalpressurelevel".as_ptr(),
            &mut token,
        )
    };
    if rc1 != 0 {
        return None;
    }
    let mut state: u64 = 0;
    // SAFETY: `token` was registered above and is cancelled immediately after.
    let rc2 = unsafe { notify_get_state(token, &mut state) };
    unsafe { notify_cancel(token) };
    if rc2 != 0 {
        return None;
    }
    let label = match state {
        0 => "nominal",
        1 => "fair",
        2 => "serious",
        _ => "critical",
    };
    Some(label.to_string())
}

#[cfg(not(target_os = "macos"))]
fn sample_thermal_state() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn sample_hid_idle_seconds() -> Option<f64> {
    use std::ffi::c_void;

    #[repr(C)]
    struct CFRange {
        location: isize,
        length: isize,
    }

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOServiceMatching(name: *const libc::c_char) -> *mut c_void;
        fn IOServiceGetMatchingService(main_port: u32, matching: *mut c_void) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *mut c_void;
        fn IOObjectRelease(object: u32) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const libc::c_char,
            encoding: u32,
        ) -> *mut c_void;
        fn CFGetTypeID(cf: *const c_void) -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFNumberGetValue(num: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFDataGetTypeID() -> usize;
        fn CFDataGetLength(data: *const c_void) -> isize;
        fn CFDataGetBytes(data: *const c_void, range: CFRange, buffer: *mut u8);
        fn CFRelease(cf: *const c_void);
    }

    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const CF_NUMBER_SINT64_TYPE: isize = 4;

    // SAFETY: CoreFoundation and IOKit retain/release ownership is balanced on
    // every exit path.
    unsafe {
        let matching = IOServiceMatching(c"IOHIDSystem".as_ptr());
        if matching.is_null() {
            return None;
        }
        let service = IOServiceGetMatchingService(0, matching);
        if service == 0 {
            return None;
        }
        let key = CFStringCreateWithCString(
            std::ptr::null(),
            c"HIDIdleTime".as_ptr(),
            CF_STRING_ENCODING_UTF8,
        );
        if key.is_null() {
            IOObjectRelease(service);
            return None;
        }
        let prop = IORegistryEntryCreateCFProperty(service, key, std::ptr::null(), 0);
        CFRelease(key);
        IOObjectRelease(service);
        if prop.is_null() {
            return None;
        }
        let type_id = CFGetTypeID(prop);
        let nanos: Option<u64> = if type_id == CFNumberGetTypeID() {
            let mut val: i64 = 0;
            let ok = CFNumberGetValue(prop, CF_NUMBER_SINT64_TYPE, (&mut val as *mut i64).cast());
            (ok != 0 && val >= 0).then_some(val as u64)
        } else if type_id == CFDataGetTypeID() && CFDataGetLength(prop) == 8 {
            let mut buf = [0u8; 8];
            CFDataGetBytes(
                prop,
                CFRange {
                    location: 0,
                    length: 8,
                },
                buf.as_mut_ptr(),
            );
            Some(u64::from_ne_bytes(buf))
        } else {
            None
        };
        CFRelease(prop);
        nanos.map(|ns| round1(ns as f64 / 1e9))
    }
}

#[cfg(not(target_os = "macos"))]
fn sample_hid_idle_seconds() -> Option<f64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ia3_isolation_mode_parsing() {
        assert_eq!(IsolationMode::parse_json(None), Ok(IsolationMode::Shared));
        assert_eq!(
            IsolationMode::parse_json(Some(&Value::Null)),
            Ok(IsolationMode::Shared)
        );
        assert_eq!(
            IsolationMode::parse_json(Some(&json!("shared"))),
            Ok(IsolationMode::Shared)
        );
        assert_eq!(
            IsolationMode::parse_json(Some(&json!("exclusive"))),
            Ok(IsolationMode::Exclusive)
        );
        for bad in [json!("none"), json!("dedicated"), json!(123), json!(true)] {
            let err = IsolationMode::parse_json(Some(&bad)).unwrap_err();
            assert!(
                err.contains("isolation must be shared or exclusive"),
                "{err}"
            );
        }
        assert_eq!(parse_allow_control(None), Ok(false));
        assert_eq!(parse_allow_control(Some(&Value::Null)), Ok(false));
        assert_eq!(parse_allow_control(Some(&json!(true))), Ok(true));
        assert!(parse_allow_control(Some(&json!("true"))).is_err());
    }

    #[test]
    fn ia3_telemetry_health_thresholds() {
        let mut t = HostTelemetry::nominal_idle(false);
        assert!(t.exclusive_unhealthy_reason().is_none());
        t.cpu_busy_pct = Some(34.9);
        t.thermal_state = Some("fair".to_string());
        assert!(t.exclusive_unhealthy_reason().is_none());
        t.cpu_busy_pct = Some(35.0);
        assert!(t
            .exclusive_unhealthy_reason()
            .unwrap()
            .contains("cpu_busy_pct"));
        t.cpu_busy_pct = Some(10.0);
        t.memory_pressure = Some("warn".to_string());
        assert!(t
            .exclusive_unhealthy_reason()
            .unwrap()
            .contains("memory_pressure"));
        t.memory_pressure = Some("normal".to_string());
        t.thermal_state = Some("serious".to_string());
        assert!(t
            .exclusive_unhealthy_reason()
            .unwrap()
            .contains("thermal_state"));
        // Unknown facts never guess unhealthy (MM-3).
        t.cpu_busy_pct = None;
        t.memory_pressure = None;
        t.thermal_state = None;
        assert!(t.exclusive_unhealthy_reason().is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ia2_live_darwin_kernel_telemetry_is_well_formed() {
        let live = sample_live_kernel_telemetry(false);
        let cpu = live.cpu_busy_pct.expect("cpu_busy_pct");
        assert!((0.0..=100.0).contains(&cpu), "cpu={cpu}");
        assert!(matches!(
            live.memory_pressure.as_deref(),
            Some("normal" | "warn" | "critical")
        ));
        assert!(matches!(
            live.thermal_state.as_deref(),
            Some("nominal" | "fair" | "serious" | "critical")
        ));
        if let Some(idle) = live.hid_idle_seconds {
            assert!(idle >= 0.0, "idle={idle}");
        }
        assert!(live.sampled_at.ends_with('Z'));
        let (cpus, mem_mb) = host_hw_resources();
        assert!(cpus >= 1 && mem_mb >= 1024);
    }
}
