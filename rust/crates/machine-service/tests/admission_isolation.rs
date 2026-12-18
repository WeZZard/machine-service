//! Host isolation, node role, telemetry, and admission budget tests
//! (`docs/arch/isolation-and-admission.md`, IA-1 to IA-4; AC-71 to AC-75).
//!
//! Each test starts one isolated `machine-service` daemon process via
//! [`common::LegacyFixture`] + [`common::Daemon`] with fake `tart`/`ssh`/`scp`
//! executables, isolated lock/state/config/DNS-SD directories, and deterministic
//! host telemetry/resource overrides via `MACHINE_SERVICE_TEST_TELEMETRY`.

mod common;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{free_port, http_timeout, write_exec, Daemon, LegacyFixture, Response};
use serde_json::{json, Value};

const LONG: Duration = Duration::from_secs(120);

const BREW_SHIM: &str = r#"#!/bin/sh
case "${1:-} ${2:-}" in
  "list --formula") printf 'jq 1.7\n'; exit 0 ;;
  "list --cask") exit 0 ;;
  "--version "*) printf 'Homebrew 4.0.0\n'; exit 0 ;;
esac
exit 0
"#;

const NPM_SHIM: &str = r#"#!/bin/sh
printf '{"dependencies":{}}\n'
exit 0
"#;

fn current_user() -> String {
    String::from_utf8(
        Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .expect("resolve current user")
            .stdout,
    )
    .expect("utf-8 user")
    .trim()
    .to_string()
}

struct MixedFixture {
    legacy: LegacyFixture,
}

impl MixedFixture {
    fn new() -> Self {
        let legacy = LegacyFixture::new();
        std::fs::create_dir_all(legacy.home.join("Library/Application Support"))
            .expect("create Application Support");
        std::fs::write(
            legacy.home.join(".zprofile"),
            format!(
                "export PATH=\"{}:/usr/bin:/bin:/usr/sbin:/sbin\"\n",
                legacy.bin.display()
            ),
        )
        .expect("write .zprofile");
        write_exec(&legacy.bin, "brew", BREW_SHIM);
        write_exec(&legacy.bin, "npm", NPM_SHIM);
        Self { legacy }
    }

    fn new_with_clone_fail_hook() -> Self {
        let fixture = Self::new();
        let tart = common::TART_SHIM.replacen(
            "op=\"${1:-}\"\n",
            "if [ \"${1:-}\" = \"clone\" ] && [ -e \"${TART_HOME:-}/fail-clone\" ]; then echo 'simulated clone failure' >&2; exit 1; fi\nop=\"${1:-}\"\n",
            1,
        );
        assert_ne!(tart, common::TART_SHIM, "clone hook must patch TART_SHIM");
        write_exec(&fixture.legacy.bin, "tart", &tart);
        fixture
    }

    fn set_clone_fail(&self, fail: bool) {
        let flag = self.legacy.tart_home.join("fail-clone");
        if fail {
            std::fs::write(&flag, b"fail\n").expect("write fail-clone flag");
        } else {
            let _ = std::fs::remove_file(&flag);
        }
    }

    fn write_instance_name(&self, name: &str) {
        std::fs::write(self.legacy.root.join("instance-name"), format!("{name}\n"))
            .expect("write instance-name");
    }

    fn telemetry_path(&self) -> PathBuf {
        self.legacy.root.join("telemetry.json")
    }

    fn write_telemetry(&self, telemetry: &Value) {
        std::fs::write(
            self.telemetry_path(),
            serde_json::to_vec(telemetry).expect("serialize telemetry"),
        )
        .expect("write telemetry.json");
    }

    fn write_healthy_telemetry(&self, logical_cpus: u64, memory_mb: u64) {
        self.write_telemetry(&json!({
            "cpu_busy_pct": 5.0,
            "memory_pressure": "normal",
            "thermal_state": "nominal",
            "hid_idle_seconds": 60.0,
            "ci_runner_busy": false,
            "logical_cpus": logical_cpus,
            "memory_mb": memory_mb,
        }));
    }

    fn daemon_env(
        &self,
        port: u16,
        role: Option<&str>,
        expose_durable: bool,
    ) -> Vec<(String, String)> {
        let user = current_user();
        let mut env: Vec<(String, String)> = self
            .legacy
            .env()
            .into_iter()
            .filter(|(k, _)| k != "MACHINE_SERVICE_PORT")
            .collect();
        env.push(("MACHINE_SERVICE_PORT".to_string(), port.to_string()));
        env.push(("MACHINE_SERVICE_HOST".to_string(), "127.0.0.1".to_string()));
        env.push(("USER".to_string(), user.clone()));
        env.push(("LOGNAME".to_string(), user));
        env.push(("SHELL".to_string(), "/bin/zsh".to_string()));
        env.push((
            "MACHINE_SERVICE_EXPOSE_DURABLE".to_string(),
            if expose_durable { "on" } else { "off" }.to_string(),
        ));
        if let Some(role) = role {
            env.push(("MACHINE_SERVICE_ROLE".to_string(), role.to_string()));
        }
        env
    }

    fn start(&self, role: Option<&str>, expose_durable: bool) -> Daemon {
        let mut last_err = String::new();
        for _ in 0..16 {
            let port = free_port();
            let env = self.daemon_env(port, role, expose_durable);
            match Daemon::try_start(&self.legacy.root, port, &[], &env) {
                Ok(daemon) => return daemon,
                Err(error) => last_err = error,
            }
        }
        panic!("daemon did not start: {last_err}");
    }

    fn spawn_expect_startup_failure(&self, role: &str) -> (std::process::ExitStatus, String) {
        let port = free_port();
        let env = self.daemon_env(port, Some(role), false);
        let stderr_path = self.legacy.root.join("startup-fail.err");
        let stderr_file = std::fs::File::create(&stderr_path).expect("create stderr file");
        let mut command = common::daemon_command(&self.legacy.root);
        command
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));
        let mut child = command.spawn().expect("spawn daemon");
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "daemon with invalid role {role:?} did not exit within 10s"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        (status, stderr)
    }

    fn tart_calls(&self) -> String {
        self.legacy.tart_calls()
    }
}

fn req(port: u16, method: &str, path: &str, body: Option<&Value>) -> Response {
    http_timeout(port, method, path, body, None, LONG)
}

fn acquire(port: u16, body: Value) -> Response {
    req(port, "POST", "/acquire", Some(&body))
}

fn release_virtual(port: u16, vm: &str) -> Response {
    req(
        port,
        "POST",
        &format!("/machines/{vm}/release"),
        Some(&json!({"reason": "test"})),
    )
}

fn release_durable(port: u16, name: &str, lease_id: &str) -> Response {
    req(
        port,
        "POST",
        &format!("/machines/{name}/release"),
        Some(&json!({"lease_id": lease_id, "reason": "test"})),
    )
}

fn get_health(port: u16) -> Value {
    let r = req(port, "GET", "/health", None);
    assert_eq!(r.status, 200, "GET /health failed: {}", r.body);
    r.body
}

fn get_machines(port: u16) -> Value {
    let r = req(port, "GET", "/machines", None);
    assert_eq!(r.status, 200, "GET /machines failed: {}", r.body);
    r.body
}

fn assert_approx(actual: Option<f64>, expected: f64, label: &str) {
    let value = actual.unwrap_or_else(|| panic!("{label}: expected numeric value, got None"));
    assert!(
        (value - expected).abs() < 0.01,
        "{label}: expected ~{expected}, got {value}"
    );
}

fn assert_rfc3339_utc(timestamp: &str) {
    let bytes = timestamp.as_bytes();
    assert!(
        bytes.len() >= 20
            && bytes[..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == b'-'
            && bytes[8..10].iter().all(u8::is_ascii_digit)
            && bytes[10] == b'T'
            && bytes[11..13].iter().all(u8::is_ascii_digit)
            && bytes[13] == b':'
            && bytes[14..16].iter().all(u8::is_ascii_digit)
            && bytes[16] == b':'
            && bytes[17..19].iter().all(u8::is_ascii_digit)
            && (timestamp.ends_with('Z') || timestamp.ends_with("+00:00")),
        "expected RFC 3339 UTC timestamp, got {timestamp:?}"
    );
}

fn assert_structured_409(response: &Response, expected_code: &str, expect_active_leases: bool) {
    assert_eq!(
        response.status, 409,
        "expected HTTP 409 {expected_code}, got {} body={}",
        response.status, response.body
    );
    assert_eq!(
        response.body["code"], expected_code,
        "unexpected refusal code: {}",
        response.body
    );
    assert_eq!(
        response.body["retryable"], true,
        "expected retryable=true: {}",
        response.body
    );
    assert!(
        response.body["error"]
            .as_str()
            .is_some_and(|msg| !msg.is_empty()),
        "expected non-empty error string: {}",
        response.body
    );
    if expect_active_leases {
        let leases = response.body["active_leases"]
            .as_array()
            .unwrap_or_else(|| panic!("expected active_leases array: {}", response.body));
        assert!(
            !leases.is_empty(),
            "expected non-empty active_leases: {}",
            response.body
        );
    }
}

// ------------------------------------------------------------------ AC-71

#[test]
fn ac71_role_defaults_to_worker_and_rejects_invalid_startup_value() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-a");

    // Unset MACHINE_SERVICE_ROLE -> defaults to worker.
    let daemon = fixture.start(None, true);
    let port = daemon.port();
    let health = get_health(port);
    let machines = get_machines(port);
    assert_eq!(health["role"], "worker", "{health}");
    assert_eq!(machines["role"], "worker", "{machines}");
    assert_eq!(
        machines["machines"]["mac-a"]["role"], "worker",
        "{machines}"
    );
    drop(daemon);

    // Empty MACHINE_SERVICE_ROLE -> defaults to worker.
    let daemon = fixture.start(Some(""), false);
    let port = daemon.port();
    assert_eq!(get_health(port)["role"], "worker");
    assert_eq!(get_machines(port)["role"], "worker");
    drop(daemon);

    // Explicit MACHINE_SERVICE_ROLE=worker.
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();
    assert_eq!(get_health(port)["role"], "worker");
    assert_eq!(get_machines(port)["role"], "worker");
    assert_eq!(get_machines(port)["machines"]["mac-a"]["role"], "worker");
    drop(daemon);

    // Invalid MACHINE_SERVICE_ROLE -> fails startup naming valid values.
    let (status, stderr) = fixture.spawn_expect_startup_failure("leader");
    assert!(!status.success(), "daemon should exit non-zero: {stderr}");
    assert!(
        stderr.contains("MACHINE_SERVICE_ROLE must be control or worker"),
        "expected role validation message in stderr, got: {stderr}"
    );
    assert!(
        fixture.legacy.vms_empty(),
        "state must not be populated on startup failure"
    );
}

#[test]
fn ac71_control_role_guards_exclusive_without_allow_control_and_validates_inputs() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-control");
    fixture.write_healthy_telemetry(16, 32768);
    let daemon = fixture.start(Some("control"), true);
    let port = daemon.port();

    let health = get_health(port);
    let machines = get_machines(port);
    assert_eq!(health["role"], "control", "{health}");
    assert_eq!(machines["role"], "control", "{machines}");
    assert_eq!(
        machines["machines"]["mac-control"]["role"], "control",
        "{machines}"
    );

    // Invalid isolation and allow_control values fail with HTTP 400 before any reservation.
    for bad_isolation in [
        json!("none"),
        json!("dedicated"),
        json!(""),
        json!(123),
        json!(true),
    ] {
        for target in [
            json!({"image": "ubuntu2404", "purpose": "bad-iso-v", "env": "none", "isolation": bad_isolation}),
            json!({"machine": "mac-control", "purpose": "bad-iso-d", "env": "none", "isolation": bad_isolation}),
        ] {
            let res = acquire(port, target);
            assert_eq!(res.status, 400, "{}", res.body);
            let msg = res.body["error"].as_str().unwrap_or_default();
            assert!(
                msg.contains("isolation must be shared or exclusive"),
                "unexpected error message: {msg}"
            );
        }
    }
    for bad_allow in [json!("yes"), json!("true"), json!(1), json!({})] {
        for target in [
            json!({"image": "ubuntu2404", "purpose": "bad-ac-v", "env": "none", "isolation": "exclusive", "allow_control": bad_allow}),
            json!({"machine": "mac-control", "purpose": "bad-ac-d", "env": "none", "isolation": "exclusive", "allow_control": bad_allow}),
        ] {
            let res = acquire(port, target);
            assert_eq!(res.status, 400, "{}", res.body);
            let msg = res.body["error"].as_str().unwrap_or_default();
            assert!(
                msg.contains("allow_control must be a boolean"),
                "unexpected error message: {msg}"
            );
        }
    }
    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");

    // Shared (explicit, omitted, and null) succeeds on control nodes for both virtual and durable.
    for (idx, isolation_field) in [Some(json!("shared")), None, Some(Value::Null)]
        .into_iter()
        .enumerate()
    {
        let mut req_v = json!({
            "image": "ubuntu2404",
            "purpose": format!("ctrl-shared-v-{idx}"),
            "cpu": 2,
            "memory_mb": 2048,
            "env": "none"
        });
        if let Some(val) = &isolation_field {
            req_v["isolation"] = val.clone();
        }
        let vm_res = acquire(port, req_v);
        assert_eq!(vm_res.status, 200, "{}", vm_res.body);
        let vm = vm_res.body["vm"].as_str().expect("vm").to_string();
        assert_eq!(release_virtual(port, &vm).status, 200);

        let mut req_d = json!({
            "machine": "mac-control",
            "purpose": format!("ctrl-shared-d-{idx}"),
            "env": "none"
        });
        if let Some(val) = &isolation_field {
            req_d["isolation"] = val.clone();
        }
        let dur_res = acquire(port, req_d);
        assert_eq!(dur_res.status, 200, "{}", dur_res.body);
        let lease_id = dur_res.body["lease_id"]
            .as_str()
            .expect("lease_id")
            .to_string();
        assert_eq!(release_durable(port, "mac-control", &lease_id).status, 200);
    }

    // Exclusive without allow_control (or with allow_control: false) fails with ROLE_CONTROL_EXCLUDED.
    for body in [
        json!({"image": "ubuntu2404", "purpose": "ctrl-excl-blocked-v", "env": "none", "isolation": "exclusive"}),
        json!({"image": "ubuntu2404", "purpose": "ctrl-excl-blocked-v2", "env": "none", "isolation": "exclusive", "allow_control": false}),
        json!({"machine": "mac-control", "purpose": "ctrl-excl-blocked-d", "env": "none", "isolation": "exclusive"}),
        json!({"machine": "mac-control", "purpose": "ctrl-excl-blocked-d2", "env": "none", "isolation": "exclusive", "allow_control": false}),
    ] {
        let res = acquire(port, body);
        assert_structured_409(&res, "ROLE_CONTROL_EXCLUDED", false);
        assert!(
            res.body["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("control node "),
            "expected 'control node ' prefix, got: {}",
            res.body
        );
    }
    assert!(
        !fixture.tart_calls().contains("ctrl-excl-blocked"),
        "blocked exclusive request must not invoke tart clone: {}",
        fixture.tart_calls()
    );
    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");

    // Exclusive with allow_control: true succeeds on virtual target.
    let vm_excl = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "ctrl-excl-v",
            "env": "none",
            "isolation": "exclusive",
            "allow_control": true
        }),
    );
    assert_eq!(vm_excl.status, 200, "{}", vm_excl.body);
    let vm = vm_excl.body["vm"].as_str().expect("vm").to_string();
    let vm_lease_id = vm_excl.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    let state = get_machines(port);
    assert_eq!(state["isolation_state"]["mode"], "exclusive");
    assert_eq!(state["isolation_state"]["exclusive_lease_id"], vm_lease_id);

    // Invalid input still returns HTTP 400 before admission lock even while exclusive is held.
    let bad_during_excl = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "bad-during-excl",
            "env": "none",
            "isolation": "bogus"
        }),
    );
    assert_eq!(bad_during_excl.status, 400, "{}", bad_during_excl.body);

    assert_eq!(release_virtual(port, &vm).status, 200);
    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");

    // Exclusive with allow_control: true succeeds on durable target.
    let dur_excl = acquire(
        port,
        json!({
            "machine": "mac-control",
            "purpose": "ctrl-excl-d",
            "env": "none",
            "isolation": "exclusive",
            "allow_control": true
        }),
    );
    assert_eq!(dur_excl.status, 200, "{}", dur_excl.body);
    let dur_lease_id = dur_excl.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    let state = get_machines(port);
    assert_eq!(state["isolation_state"]["mode"], "exclusive");
    assert_eq!(state["isolation_state"]["exclusive_lease_id"], dur_lease_id);
    assert_eq!(
        release_durable(port, "mac-control", &dur_lease_id).status,
        200
    );
    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");
}

// ------------------------------------------------------------------ AC-72

#[test]
fn ac72_machines_endpoint_reports_identity_role_resources_isolation_and_live_telemetry() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-b");
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    let health = get_health(port);
    let machines = get_machines(port);

    assert_eq!(machines["instance"], "mac-b", "{machines}");
    assert_eq!(machines["machine_id"], health["machine_id"], "{machines}");
    assert_eq!(machines["role"], "worker", "{machines}");

    let resources = machines["resources"]
        .as_object()
        .unwrap_or_else(|| panic!("missing resources object: {machines}"));
    assert!(
        resources["logical_cpus"].as_u64().is_some_and(|n| n > 0),
        "{machines}"
    );
    assert!(
        resources["memory_mb"].as_u64().is_some_and(|n| n > 0),
        "{machines}"
    );
    assert!(
        resources["memory_gib"].as_f64().is_some_and(|n| n > 0.0),
        "{machines}"
    );
    assert_eq!(resources["reserved_cpus"].as_u64(), Some(0), "{machines}");
    assert_eq!(
        resources["reserved_memory_mb"].as_u64(),
        Some(0),
        "{machines}"
    );
    assert_approx(
        resources["reserved_memory_gib"].as_f64(),
        0.0,
        "reserved_memory_gib",
    );

    assert_eq!(machines["isolation_state"]["mode"], "idle", "{machines}");
    assert!(
        machines["isolation_state"]["exclusive_lease_id"].is_null(),
        "{machines}"
    );
    assert_eq!(
        machines["isolation_state"]["shared_lease_count"].as_u64(),
        Some(0),
        "{machines}"
    );

    let telemetry = machines["telemetry"]
        .as_object()
        .unwrap_or_else(|| panic!("missing telemetry object: {machines}"));
    assert!(
        telemetry["cpu_busy_pct"]
            .as_f64()
            .is_some_and(|v| (0.0..35.0).contains(&v)),
        "{machines}"
    );
    assert_eq!(telemetry["memory_pressure"], "normal", "{machines}");
    assert_eq!(telemetry["thermal_state"], "nominal", "{machines}");
    assert!(telemetry.contains_key("hid_idle_seconds"), "{machines}");
    assert_eq!(telemetry["ci_runner_busy"], false, "{machines}");
    let sampled_at = telemetry["sampled_at"]
        .as_str()
        .expect("sampled_at must be a string");
    assert_rfc3339_utc(sampled_at);

    // Update MACHINE_SERVICE_TEST_TELEMETRY live without restarting daemon.
    fixture.write_telemetry(&json!({
        "cpu_busy_pct": 23.5,
        "memory_pressure": "warn",
        "thermal_state": "fair",
        "hid_idle_seconds": 120.5,
        "ci_runner_busy": true,
        "logical_cpus": 20,
        "memory_mb": 49152
    }));
    let updated = get_machines(port);
    assert_approx(
        updated["telemetry"]["cpu_busy_pct"].as_f64(),
        23.5,
        "cpu_busy_pct",
    );
    assert_eq!(updated["telemetry"]["memory_pressure"], "warn");
    assert_eq!(updated["telemetry"]["thermal_state"], "fair");
    assert_approx(
        updated["telemetry"]["hid_idle_seconds"].as_f64(),
        120.5,
        "hid_idle_seconds",
    );
    assert_eq!(updated["telemetry"]["ci_runner_busy"], true);
    assert_rfc3339_utc(
        updated["telemetry"]["sampled_at"]
            .as_str()
            .expect("sampled_at"),
    );
    assert_eq!(updated["resources"]["logical_cpus"].as_u64(), Some(20));
    assert_eq!(updated["resources"]["memory_mb"].as_u64(), Some(49152));
    assert_approx(
        updated["resources"]["memory_gib"].as_f64(),
        48.0,
        "memory_gib",
    );

    // Update a second time to verify subsequent live reads.
    fixture.write_healthy_telemetry(12, 24576);
    let recovered = get_machines(port);
    assert_approx(
        recovered["telemetry"]["cpu_busy_pct"].as_f64(),
        5.0,
        "cpu_busy_pct",
    );
    assert_eq!(recovered["telemetry"]["memory_pressure"], "normal");
    assert_eq!(recovered["telemetry"]["thermal_state"], "nominal");
    assert_eq!(recovered["telemetry"]["ci_runner_busy"], false);
    assert_eq!(recovered["resources"]["logical_cpus"].as_u64(), Some(12));
    assert_eq!(recovered["resources"]["memory_mb"].as_u64(), Some(24576));
    drop(daemon);

    // Virtual-only instance (durable exposure off) still exposes all AC-72 top-level fields.
    let virtual_only = fixture.start(Some("worker"), false);
    let vo_machines = get_machines(virtual_only.port());
    assert_eq!(vo_machines["instance"], "mac-b");
    assert_eq!(vo_machines["role"], "worker");
    assert!(vo_machines["resources"].is_object());
    assert_eq!(vo_machines["isolation_state"]["mode"], "idle");
    assert!(vo_machines["telemetry"].is_object());
}

// ------------------------------------------------------------------ AC-73

#[test]
fn ac73_exclusive_virtual_blocks_shared_and_durable_until_release() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(16, 32768);
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    let excl_vm = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "excl-vm",
            "isolation": "exclusive",
            "env": "none"
        }),
    );
    assert_eq!(excl_vm.status, 200, "{}", excl_vm.body);
    let vm = excl_vm.body["vm"].as_str().expect("vm").to_string();
    let lease_id = excl_vm.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    let machines = get_machines(port);
    assert_eq!(machines["isolation_state"]["mode"], "exclusive");
    assert_eq!(machines["isolation_state"]["exclusive_lease_id"], lease_id);
    assert_eq!(
        machines["isolation_state"]["shared_lease_count"].as_u64(),
        Some(0)
    );

    // Shared virtual, exclusive virtual, shared durable, exclusive durable are all blocked.
    for blocked in [
        json!({"image": "ubuntu2404", "purpose": "blk-shared-v", "isolation": "shared", "cpu": 2, "memory_mb": 2048, "env": "none"}),
        json!({"image": "macos26", "purpose": "blk-excl-v", "isolation": "exclusive", "env": "none"}),
        json!({"machine": "mac-worker", "purpose": "blk-shared-d", "isolation": "shared", "env": "none"}),
        json!({"machine": "mac-worker", "purpose": "blk-excl-d", "isolation": "exclusive", "env": "none"}),
    ] {
        let res = acquire(port, blocked);
        assert_structured_409(&res, "EXCLUSIVE_LEASE_HELD", true);
    }

    assert_eq!(release_virtual(port, &vm).status, 200);
    let after_release = get_machines(port);
    assert_eq!(after_release["isolation_state"]["mode"], "idle");
    assert!(after_release["isolation_state"]["exclusive_lease_id"].is_null());
}

#[test]
fn ac73_shared_leases_block_exclusive_across_virtual_and_durable_until_all_released() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(16, 32768);
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    // Shared virtual active -> blocks exclusive virtual and exclusive durable.
    let shared_vm = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "shared-vm",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 2048,
            "env": "none"
        }),
    );
    assert_eq!(shared_vm.status, 200, "{}", shared_vm.body);
    let vm = shared_vm.body["vm"].as_str().expect("vm").to_string();

    let state = get_machines(port);
    assert_eq!(state["isolation_state"]["mode"], "shared");
    assert!(state["isolation_state"]["exclusive_lease_id"].is_null());
    assert_eq!(
        state["isolation_state"]["shared_lease_count"].as_u64(),
        Some(1)
    );

    for blocked in [
        json!({"image": "macos26", "purpose": "blk-excl-vm", "isolation": "exclusive", "env": "none"}),
        json!({"machine": "mac-worker", "purpose": "blk-excl-dur", "isolation": "exclusive", "env": "none"}),
    ] {
        let res = acquire(port, blocked);
        assert_structured_409(&res, "SHARED_LEASES_ACTIVE", true);
    }

    // A shared durable lease can coexist with a shared virtual lease.
    let shared_dur = acquire(
        port,
        json!({
            "machine": "mac-worker",
            "purpose": "shared-dur",
            "isolation": "shared",
            "env": "none"
        }),
    );
    assert_eq!(shared_dur.status, 200, "{}", shared_dur.body);
    let dur_lease_id = shared_dur.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    assert_eq!(
        get_machines(port)["isolation_state"]["shared_lease_count"].as_u64(),
        Some(2)
    );

    // Releasing only the virtual lease leaves the shared durable lease holding shared mode.
    assert_eq!(release_virtual(port, &vm).status, 200);
    let mid = get_machines(port);
    assert_eq!(mid["isolation_state"]["mode"], "shared");
    assert_eq!(
        mid["isolation_state"]["shared_lease_count"].as_u64(),
        Some(1)
    );
    let blk = acquire(
        port,
        json!({"image": "ubuntu2404", "purpose": "blk-excl-while-dur", "isolation": "exclusive", "env": "none"}),
    );
    assert_structured_409(&blk, "SHARED_LEASES_ACTIVE", true);

    // Releasing the shared durable lease returns the host to idle; exclusive now succeeds.
    assert_eq!(
        release_durable(port, "mac-worker", &dur_lease_id).status,
        200
    );
    let idle = get_machines(port);
    assert_eq!(idle["isolation_state"]["mode"], "idle");
    assert_eq!(
        idle["isolation_state"]["shared_lease_count"].as_u64(),
        Some(0)
    );

    let excl = acquire(
        port,
        json!({"image": "ubuntu2404", "purpose": "excl-after-shared", "isolation": "exclusive", "env": "none"}),
    );
    assert_eq!(excl.status, 200, "{}", excl.body);
    let excl_vm = excl.body["vm"].as_str().expect("vm").to_string();
    assert_eq!(release_virtual(port, &excl_vm).status, 200);
}

#[test]
fn ac73_exclusive_durable_blocks_virtual_and_durable_and_preserves_durable_conflict_text() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(16, 32768);
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    // Exclusive durable lease.
    let excl_dur = acquire(
        port,
        json!({
            "machine": "mac-worker",
            "purpose": "excl-dur",
            "isolation": "exclusive",
            "env": "none"
        }),
    );
    assert_eq!(excl_dur.status, 200, "{}", excl_dur.body);
    let dur_lease_id = excl_dur.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    let state = get_machines(port);
    assert_eq!(state["isolation_state"]["mode"], "exclusive");
    assert_eq!(state["isolation_state"]["exclusive_lease_id"], dur_lease_id);

    // Virtual acquires (shared and exclusive) fail with EXCLUSIVE_LEASE_HELD.
    for blocked_vm in [
        json!({"image": "ubuntu2404", "purpose": "blk-shared-vm", "isolation": "shared", "cpu": 2, "memory_mb": 2048, "env": "none"}),
        json!({"image": "ubuntu2404", "purpose": "blk-excl-vm", "isolation": "exclusive", "env": "none"}),
    ] {
        let res = acquire(port, blocked_vm);
        assert_structured_409(&res, "EXCLUSIVE_LEASE_HELD", true);
    }

    // Durable-on-durable conflicts keep legacy message text and code EXCLUSIVE_LEASE_HELD.
    for isolation in ["shared", "exclusive"] {
        let res = acquire(
            port,
            json!({
                "machine": "mac-worker",
                "purpose": "blk-dur",
                "isolation": isolation,
                "env": "none"
            }),
        );
        assert_structured_409(&res, "EXCLUSIVE_LEASE_HELD", true);
        assert!(
            res.body["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("durable machine leased: mac-worker (purpose excl-dur, until "),
            "expected durable conflict message prefix, got: {}",
            res.body
        );
    }

    // Release exclusive durable -> idle -> virtual acquire succeeds again.
    assert_eq!(
        release_durable(port, "mac-worker", &dur_lease_id).status,
        200
    );
    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");
    let vm_ok = acquire(
        port,
        json!({"image": "ubuntu2404", "purpose": "vm-after-dur", "isolation": "shared", "cpu": 2, "memory_mb": 2048, "env": "none"}),
    );
    assert_eq!(vm_ok.status, 200, "{}", vm_ok.body);
    let vm = vm_ok.body["vm"].as_str().expect("vm").to_string();
    assert_eq!(release_virtual(port, &vm).status, 200);

    // Shared durable conflict uses DURABLE_MACHINE_LEASED while preserving error text.
    let shared_dur = acquire(
        port,
        json!({"machine": "mac-worker", "purpose": "shared-dur-holder", "isolation": "shared", "env": "none"}),
    );
    assert_eq!(shared_dur.status, 200, "{}", shared_dur.body);
    let shared_dur_id = shared_dur.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();

    let dur_conflict = acquire(
        port,
        json!({"machine": "mac-worker", "purpose": "shared-dur-contender", "isolation": "shared", "env": "none"}),
    );
    assert_structured_409(&dur_conflict, "DURABLE_MACHINE_LEASED", true);
    assert!(
        dur_conflict.body["error"]
            .as_str()
            .unwrap_or_default()
            .starts_with("durable machine leased: mac-worker (purpose shared-dur-holder, until "),
        "expected durable conflict message prefix, got: {}",
        dur_conflict.body
    );

    assert_eq!(
        release_durable(port, "mac-worker", &shared_dur_id).status,
        200
    );
    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");
}

#[test]
fn ac73_concurrent_cross_kind_exclusive_acquires_serialize_atomically() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(16, 32768);
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    let (res_vm, res_dur) = std::thread::scope(|scope| {
        let t1 = scope.spawn(|| {
            acquire(
                port,
                json!({
                    "image": "ubuntu2404",
                    "purpose": "race-vm",
                    "isolation": "exclusive",
                    "env": "none"
                }),
            )
        });
        let t2 = scope.spawn(|| {
            acquire(
                port,
                json!({
                    "machine": "mac-worker",
                    "purpose": "race-dur",
                    "isolation": "exclusive",
                    "env": "none"
                }),
            )
        });
        (
            t1.join().expect("vm thread"),
            t2.join().expect("dur thread"),
        )
    });

    match (res_vm.status, res_dur.status) {
        (200, 409) => {
            assert_structured_409(&res_dur, "EXCLUSIVE_LEASE_HELD", true);
            let vm = res_vm.body["vm"].as_str().expect("vm");
            assert_eq!(release_virtual(port, vm).status, 200);
        }
        (409, 200) => {
            assert_structured_409(&res_vm, "EXCLUSIVE_LEASE_HELD", true);
            let lease_id = res_dur.body["lease_id"].as_str().expect("lease_id");
            assert_eq!(release_durable(port, "mac-worker", lease_id).status, 200);
        }
        other => panic!(
            "expected exactly one 200 and one 409, got {other:?}: vm={} dur={}",
            res_vm.body, res_dur.body
        ),
    }

    assert_eq!(get_machines(port)["isolation_state"]["mode"], "idle");
}

#[test]
fn ac73_failed_exclusive_virtual_provision_rolls_back_isolation_state() {
    let fixture = MixedFixture::new_with_clone_fail_hook();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(16, 32768);
    fixture.set_clone_fail(true);
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    let failed = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "excl-clone-fail",
            "isolation": "exclusive",
            "cpu": 4,
            "memory_mb": 4096,
            "env": "none"
        }),
    );
    assert_ne!(failed.status, 200, "{}", failed.body);

    let after = get_machines(port);
    assert_eq!(after["isolation_state"]["mode"], "idle", "{after}");
    assert!(
        after["isolation_state"]["exclusive_lease_id"].is_null(),
        "{after}"
    );
    assert_eq!(
        after["resources"]["reserved_cpus"].as_u64(),
        Some(0),
        "{after}"
    );
    assert_eq!(
        after["resources"]["reserved_memory_mb"].as_u64(),
        Some(0),
        "{after}"
    );

    fixture.set_clone_fail(false);
    let ok = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "shared-after-rollback",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 2048,
            "env": "none"
        }),
    );
    assert_eq!(ok.status, 200, "{}", ok.body);
    let vm = ok.body["vm"].as_str().expect("vm").to_string();
    assert_eq!(release_virtual(port, &vm).status, 200);
}

// ------------------------------------------------------------------ AC-74

#[test]
fn ac74_exclusive_refuses_unhealthy_telemetry_and_busy_ci_while_shared_coexists() {
    let fixture = MixedFixture::new();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(16, 32768);
    let daemon = fixture.start(Some("worker"), true);
    let port = daemon.port();

    let unhealthy_cases = [
        (
            "cpu >= 35 (42.0)",
            json!({"cpu_busy_pct": 42.0, "memory_pressure": "normal", "thermal_state": "nominal", "ci_runner_busy": false, "logical_cpus": 16, "memory_mb": 32768}),
        ),
        (
            "cpu == 35.0 boundary",
            json!({"cpu_busy_pct": 35.0, "memory_pressure": "normal", "thermal_state": "nominal", "ci_runner_busy": false, "logical_cpus": 16, "memory_mb": 32768}),
        ),
        (
            "memory_pressure warn",
            json!({"cpu_busy_pct": 5.0, "memory_pressure": "warn", "thermal_state": "nominal", "ci_runner_busy": false, "logical_cpus": 16, "memory_mb": 32768}),
        ),
        (
            "memory_pressure critical",
            json!({"cpu_busy_pct": 5.0, "memory_pressure": "critical", "thermal_state": "nominal", "ci_runner_busy": false, "logical_cpus": 16, "memory_mb": 32768}),
        ),
        (
            "thermal_state serious",
            json!({"cpu_busy_pct": 5.0, "memory_pressure": "normal", "thermal_state": "serious", "ci_runner_busy": false, "logical_cpus": 16, "memory_mb": 32768}),
        ),
        (
            "thermal_state critical",
            json!({"cpu_busy_pct": 5.0, "memory_pressure": "normal", "thermal_state": "critical", "ci_runner_busy": false, "logical_cpus": 16, "memory_mb": 32768}),
        ),
    ];

    for (idx, (label, telemetry)) in unhealthy_cases.into_iter().enumerate() {
        fixture.write_telemetry(&telemetry);

        for target in [
            json!({"image": "ubuntu2404", "purpose": format!("excl-unhealthy-v-{idx}"), "isolation": "exclusive", "env": "none"}),
            json!({"machine": "mac-worker", "purpose": format!("excl-unhealthy-d-{idx}"), "isolation": "exclusive", "env": "none"}),
        ] {
            let res = acquire(port, target);
            assert_structured_409(&res, "TELEMETRY_UNHEALTHY", false);
            assert!(
                res.body["telemetry"].is_object(),
                "{label}: expected telemetry diagnostic context in {}",
                res.body
            );
        }

        // Shared acquisitions still succeed despite high CPU / warn pressure / thermal state.
        let shared_vm = acquire(
            port,
            json!({"image": "ubuntu2404", "purpose": format!("shared-under-load-{idx}"), "isolation": "shared", "cpu": 2, "memory_mb": 2048, "env": "none"}),
        );
        assert_eq!(shared_vm.status, 200, "{label}: {}", shared_vm.body);
        let vm = shared_vm.body["vm"].as_str().expect("vm").to_string();
        assert_eq!(release_virtual(port, &vm).status, 200);
    }

    // Just below thresholds (cpu_busy_pct 34.9, thermal_state fair, normal memory, idle CI) -> allowed.
    fixture.write_telemetry(&json!({
        "cpu_busy_pct": 34.9,
        "memory_pressure": "normal",
        "thermal_state": "fair",
        "ci_runner_busy": false,
        "logical_cpus": 16,
        "memory_mb": 32768
    }));
    let ok_excl = acquire(
        port,
        json!({"image": "ubuntu2404", "purpose": "excl-below-threshold", "isolation": "exclusive", "env": "none"}),
    );
    assert_eq!(ok_excl.status, 200, "{}", ok_excl.body);
    let vm = ok_excl.body["vm"].as_str().expect("vm").to_string();
    assert_eq!(release_virtual(port, &vm).status, 200);

    // Busy CI runner: exclusive refused with CI_RUNNER_BUSY, shared virtual & durable succeed (AC-32 / HY-5).
    fixture.write_telemetry(&json!({
        "cpu_busy_pct": 5.0,
        "memory_pressure": "normal",
        "thermal_state": "nominal",
        "ci_runner_busy": true,
        "logical_cpus": 16,
        "memory_mb": 32768
    }));

    for target in [
        json!({"image": "ubuntu2404", "purpose": "excl-ci-v", "isolation": "exclusive", "env": "none"}),
        json!({"machine": "mac-worker", "purpose": "excl-ci-d", "isolation": "exclusive", "env": "none"}),
    ] {
        let res = acquire(port, target);
        assert_structured_409(&res, "CI_RUNNER_BUSY", false);
        assert_eq!(
            res.body["telemetry"]["ci_runner_busy"], true,
            "expected telemetry.ci_runner_busy=true: {}",
            res.body
        );
    }

    let shared_vm = acquire(
        port,
        json!({"image": "ubuntu2404", "purpose": "shared-ci-v", "isolation": "shared", "cpu": 2, "memory_mb": 2048, "env": "none"}),
    );
    assert_eq!(shared_vm.status, 200, "{}", shared_vm.body);
    let vm = shared_vm.body["vm"].as_str().expect("vm").to_string();
    assert_eq!(release_virtual(port, &vm).status, 200);

    let shared_dur = acquire(
        port,
        json!({"machine": "mac-worker", "purpose": "shared-ci-d", "isolation": "shared", "env": "none"}),
    );
    assert_eq!(shared_dur.status, 200, "{}", shared_dur.body);
    let dur_lease_id = shared_dur.body["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    assert_eq!(
        release_durable(port, "mac-worker", &dur_lease_id).status,
        200
    );
}

// ------------------------------------------------------------------ AC-75

#[test]
fn ac75_shared_virtual_enforces_cpu_and_memory_budgets_and_recovers_on_release() {
    let fixture = MixedFixture::new_with_clone_fail_hook();
    fixture.write_instance_name("mac-worker");
    fixture.write_healthy_telemetry(12, 24576);
    let daemon = fixture.start(Some("worker"), false);
    let port = daemon.port();

    // 1. CPU budget exhaustion (12 logical CPUs = two 6-CPU leases).
    let vm1 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "budget-1",
            "isolation": "shared",
            "cpu": 6,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_eq!(vm1.status, 200, "{}", vm1.body);
    let vm1_name = vm1.body["vm"].as_str().expect("vm1").to_string();

    let vm2 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "budget-2",
            "isolation": "shared",
            "cpu": 6,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_eq!(vm2.status, 200, "{}", vm2.body);
    let vm2_name = vm2.body["vm"].as_str().expect("vm2").to_string();

    let mid = get_machines(port);
    assert_eq!(mid["resources"]["logical_cpus"].as_u64(), Some(12));
    assert_eq!(mid["resources"]["memory_mb"].as_u64(), Some(24576));
    assert_eq!(mid["resources"]["reserved_cpus"].as_u64(), Some(12));
    assert_eq!(mid["resources"]["reserved_memory_mb"].as_u64(), Some(16384));
    assert_approx(
        mid["resources"]["reserved_memory_gib"].as_f64(),
        16.0,
        "reserved_memory_gib",
    );
    assert_eq!(mid["isolation_state"]["mode"], "shared");
    assert_eq!(
        mid["isolation_state"]["shared_lease_count"].as_u64(),
        Some(2)
    );

    let refused = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "budget-3-refused",
            "isolation": "shared",
            "cpu": 6,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_structured_409(&refused, "RESOURCE_BUDGET_EXCEEDED", true);

    // Release one VM -> reserved_cpus drops to 6 -> third acquire now fits.
    assert_eq!(release_virtual(port, &vm1_name).status, 200);
    let after_one = get_machines(port);
    assert_eq!(after_one["resources"]["reserved_cpus"].as_u64(), Some(6));
    assert_eq!(
        after_one["resources"]["reserved_memory_mb"].as_u64(),
        Some(8192)
    );

    let vm3 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "budget-3-ok",
            "isolation": "shared",
            "cpu": 6,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_eq!(vm3.status, 200, "{}", vm3.body);
    let vm3_name = vm3.body["vm"].as_str().expect("vm3").to_string();

    assert_eq!(release_virtual(port, &vm2_name).status, 200);
    assert_eq!(release_virtual(port, &vm3_name).status, 200);
    let idle = get_machines(port);
    assert_eq!(idle["resources"]["reserved_cpus"].as_u64(), Some(0));
    assert_eq!(idle["resources"]["reserved_memory_mb"].as_u64(), Some(0));
    assert_eq!(idle["isolation_state"]["mode"], "idle");

    // 2. Default image resources (6 CPUs / 16384 MB) count toward budget too.
    let def1 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "default-1",
            "isolation": "shared",
            "env": "none"
        }),
    );
    assert_eq!(def1.status, 200, "{}", def1.body);
    let def1_name = def1.body["vm"].as_str().expect("def1").to_string();
    let def_mid = get_machines(port);
    assert_eq!(def_mid["resources"]["reserved_cpus"].as_u64(), Some(6));
    assert_eq!(
        def_mid["resources"]["reserved_memory_mb"].as_u64(),
        Some(16384)
    );
    let def2 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "default-2-oversubscribed-mem",
            "isolation": "shared",
            "env": "none"
        }),
    );
    assert_structured_409(&def2, "RESOURCE_BUDGET_EXCEEDED", true);
    assert_eq!(release_virtual(port, &def1_name).status, 200);

    // 3. Memory-only oversubscription (32 CPUs available, 16384 MB total).
    fixture.write_healthy_telemetry(32, 16384);
    let m1 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "mem-1",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_eq!(m1.status, 200, "{}", m1.body);
    let m1_name = m1.body["vm"].as_str().expect("m1").to_string();

    let m2 = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "mem-2",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_eq!(m2.status, 200, "{}", m2.body);
    let m2_name = m2.body["vm"].as_str().expect("m2").to_string();

    let m3_refused = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "mem-3-refused",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 4096,
            "env": "none"
        }),
    );
    assert_structured_409(&m3_refused, "RESOURCE_BUDGET_EXCEEDED", true);

    assert_eq!(release_virtual(port, &m1_name).status, 200);
    let m3_ok = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "mem-3-ok",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 4096,
            "env": "none"
        }),
    );
    assert_eq!(m3_ok.status, 200, "{}", m3_ok.body);
    let m3_name = m3_ok.body["vm"].as_str().expect("m3").to_string();
    assert_eq!(release_virtual(port, &m2_name).status, 200);
    assert_eq!(release_virtual(port, &m3_name).status, 200);

    // 4. Rollback on failed shared virtual provision restores reserved budget.
    fixture.set_clone_fail(true);
    let fail_shared = acquire(
        port,
        json!({
            "image": "ubuntu2404",
            "purpose": "shared-rollback",
            "isolation": "shared",
            "cpu": 6,
            "memory_mb": 8192,
            "env": "none"
        }),
    );
    assert_ne!(fail_shared.status, 200, "{}", fail_shared.body);
    let after_rollback = get_machines(port);
    assert_eq!(
        after_rollback["resources"]["reserved_cpus"].as_u64(),
        Some(0)
    );
    assert_eq!(
        after_rollback["resources"]["reserved_memory_mb"].as_u64(),
        Some(0)
    );
    assert_eq!(after_rollback["isolation_state"]["mode"], "idle");
    fixture.set_clone_fail(false);

    // 5. macOS VM 2-guest cap emits structured MACOS_VM_LIMIT_REACHED when budget permits.
    fixture.write_healthy_telemetry(32, 65536);
    let mac1 = acquire(
        port,
        json!({
            "image": "macos26",
            "purpose": "mac-cap-1",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 2048,
            "env": "none"
        }),
    );
    assert_eq!(mac1.status, 200, "{}", mac1.body);
    let mac1_name = mac1.body["vm"].as_str().expect("mac1").to_string();

    let mac2 = acquire(
        port,
        json!({
            "image": "macos26",
            "purpose": "mac-cap-2",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 2048,
            "env": "none"
        }),
    );
    assert_eq!(mac2.status, 200, "{}", mac2.body);
    let mac2_name = mac2.body["vm"].as_str().expect("mac2").to_string();

    let mac3 = acquire(
        port,
        json!({
            "image": "macos26",
            "purpose": "mac-cap-3",
            "isolation": "shared",
            "cpu": 2,
            "memory_mb": 2048,
            "env": "none"
        }),
    );
    assert_structured_409(&mac3, "MACOS_VM_LIMIT_REACHED", false);
    if let Some(leases) = mac3.body.get("active_leases") {
        assert!(
            leases.as_array().is_some_and(|arr| !arr.is_empty()),
            "expected non-empty active_leases when present: {}",
            mac3.body
        );
    }

    assert_eq!(release_virtual(port, &mac1_name).status, 200);
    assert_eq!(release_virtual(port, &mac2_name).status, 200);
}
