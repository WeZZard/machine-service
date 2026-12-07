# Isolation and admission (IA)

## Why

- Running multiple timing-sensitive workloads (such as 60 fps animation audits) concurrently on one Apple Silicon Mac causes CPU, unified-memory, and GPU contention that produces false-negative frame drops (DC-358).
- macOS XNU offers no hard CPU core pinning (`cpuset` or `sched_setaffinity`) and Apple Silicon provides no hardware GPU slicing (SR-IOV or MIG), so deterministic isolation requires whole-host exclusivity on a dedicated worker Mac (DC-358).
- Control hosts that run local development tools and orchestration must not be locked exclusively by automatic fleet placement unless an operator or caller pins them explicitly (DC-359).
- Virtual machines without an explicit per-image concurrency cap (such as Linux VMs) also need host CPU and memory reservation accounting so `shared` leases cannot oversubscribe the host (DC-359).

```mermaid
flowchart TD
    Req["POST /acquire (image or machine, isolation, allow_control)"] --> Lock["HostAdmission atomic lock"]
    Lock --> Role{"role == control && exclusive && !allow_control?"}
    Role -->|Yes| R1["409 ROLE_CONTROL_EXCLUDED"]
    Role -->|No| Excl{"Active exclusive lease on host?"}
    Excl -->|Yes| R2["409 EXCLUSIVE_LEASE_HELD / DURABLE_MACHINE_LEASED"]
    Excl -->|No| SharedCheck{"Request is exclusive && any active lease?"}
    SharedCheck -->|Yes| R3["409 SHARED_LEASES_ACTIVE"]
    SharedCheck -->|No| TelCheck{"Request is exclusive && (ci_runner_busy || telemetry unhealthy)?"}
    TelCheck -->|Yes| R4["409 CI_RUNNER_BUSY / TELEMETRY_UNHEALTHY"]
    TelCheck -->|No| Budget{"Request is shared virtual && exceeds host CPU or memory budget?"}
    Budget -->|Yes| R5["409 RESOURCE_BUDGET_EXCEEDED"]
    Budget -->|No| Admit["Reserve slot and proceed with provisioning"]
```

## IA-1: Node roles

- Every `machine-service` instance has a node role configured by `MACHINE_SERVICE_ROLE`, which accepts `worker` or `control` and defaults to `worker` when unset or empty (DC-359).
- Any other value of `MACHINE_SERVICE_ROLE` stops the daemon at startup with an error naming the two valid values so a typo never misclassifies a host.
- Every instance publishes its `role` in `GET /health`, at the top level of `GET /machines`, and on its durable machine record when durable exposure is enabled.
- An instance with `role: "control"` admits `shared` leases within host resource budgets and refuses unpinned `exclusive` leases with HTTP 409 `ROLE_CONTROL_EXCLUDED` unless the caller explicitly sets `allow_control: true`.

## IA-2: Host telemetry

- Every `GET /machines` response includes a top-level `telemetry` object reporting `cpu_busy_pct`, `memory_pressure`, `thermal_state`, `hid_idle_seconds`, `ci_runner_busy`, and `sampled_at` (RFC 3339 UTC timestamp) (DC-359).
- Production instances sample kernel metrics directly without spawning external tools: `cpu_busy_pct` from Mach `HOST_CPU_LOAD_INFO` tick deltas, `memory_pressure` from `sysctlbyname("kern.memorystatus_vm_pressure_level")`, `thermal_state` from `com.apple.system.thermalpressurelevel` via `libSystem` notify state, `hid_idle_seconds` from IOKit `IOHIDSystem`, and `ci_runner_busy` from the existing CI runner process check ([HY-5](hygiene.md#hy-5-coexistence-with-the-ci-runner)).
- Isolated test builds (`service_layout::test_build::is_isolated()`) read optional telemetry and resource-budget overrides from the JSON file named by `MACHINE_SERVICE_TEST_TELEMETRY` and default to nominal idle telemetry when the variable is unset or the file is absent, keeping parallel test runs deterministic.
- A fact that cannot be observed is reported as `null` and never guessed ([MM-3](machines.md#mm-3-capability-report)).

## IA-3: Whole-host isolation and resource budget ledger

- `POST /acquire` accepts an optional `isolation` field (`"shared"` or `"exclusive"`, defaulting to `"shared"` when omitted or `null`) and an optional boolean `allow_control` field (defaulting to `false`) on both virtual and durable machine requests (DC-359).
- Any invalid `isolation` or `allow_control` value is rejected with HTTP 400 before any lock or reservation is taken.
- One host-wide `HostAdmission` lock serializes reservation checks across both virtual and durable acquisitions in strict outer-to-inner order (`HostAdmission` outer, state and durable locks inner), preventing cross-kind races without introducing lock cycles.
- While an `exclusive` lease is active on either a virtual or durable machine, every subsequent `shared` and `exclusive` acquisition on that host is refused until the exclusive lease releases or rolls back.
- While one or more `shared` leases are active on either a virtual or durable machine, any subsequent `exclusive` acquisition on that host is refused until all active leases finish.
- An `exclusive` acquisition is also refused when `ci_runner_busy` is `true`, when `cpu_busy_pct` is greater than or equal to `35.0`, when `memory_pressure` is `"warn"` or `"critical"`, or when `thermal_state` is `"serious"` or `"critical"`; `shared` acquisitions retain non-refusing CI coexistence ([HY-5](hygiene.md#hy-5-coexistence-with-the-ci-runner)).
- Every `shared` virtual acquisition checks its effective CPU and memory allocation against the host's total logical CPUs and memory bytes minus currently reserved active virtual leases (`pending`, `provisioning`, and `running`), refusing oversubscription with HTTP 409 `RESOURCE_BUDGET_EXCEEDED`.
- `GET /machines` reports top-level `instance`, `machine_id`, `role`, `resources` (`logical_cpus`, `memory_mb`, `memory_gib`, `reserved_cpus`, `reserved_memory_mb`, `reserved_memory_gib`), `isolation_state` (`mode`: `"idle"`, `"shared"`, or `"exclusive"`; `exclusive_lease_id`; `shared_lease_count`), and `telemetry`.

## IA-4: Structured HTTP 409 admission refusals

- Every capacity, role, isolation, resource-budget, and telemetry refusal returns HTTP 409 with the human-readable `"error"` message plus `"code"`, `"retryable": true`, and diagnostic context (`"active_leases"` or `"telemetry"` when applicable) so clients fail over across candidates or return `CAPACITY_BUSY` immediately (DC-358, DC-359).
- The structured refusal codes are `ROLE_CONTROL_EXCLUDED`, `EXCLUSIVE_LEASE_HELD`, `SHARED_LEASES_ACTIVE`, `CI_RUNNER_BUSY`, `TELEMETRY_UNHEALTHY`, `RESOURCE_BUDGET_EXCEEDED`, `MACOS_VM_LIMIT_REACHED`, `DURABLE_MACHINE_LEASED`, and `DURABLE_MACHINE_UNAVAILABLE`.
- Durable-on-durable conflicts preserve the existing `"durable machine leased: <name> (purpose <purpose>, until <time>)"` text in `"error"` while setting `"code"` to `"EXCLUSIVE_LEASE_HELD"` when the holder is exclusive and `"DURABLE_MACHINE_LEASED"` otherwise.
