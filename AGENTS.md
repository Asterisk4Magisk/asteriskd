# asteriskd development guide

These instructions cover the native `asteriskd` tree. In an Android checkout,
also follow the parent project's guidance. Keep [README.md](README.md)
focused on behavior that callers depend on.

## Where to work

| Path | Responsibility |
| --- | --- |
| [asteriskd.c](asteriskd.c), [asteriskd.h](asteriskd.h) | Process entry, CLI backends and common declarations. |
| [core/](core/) | Configuration and JSON, supported combinations, logging, state and platform utilities. |
| [runtime/](runtime/) | Control protocol, event loop, lifecycle transitions and event publication. |
| [process/](process/) | Core, helper and matcher launch specifications, readiness, identity and termination. |
| [service/](service/) | Wi-Fi, schedules, keyguard and power events, including Android Binder access. |
| [network/](network/) | Network snapshots, hotspot selection and the DNS enhancement client. |
| [rules/](rules/) | Traffic policy, marks, rule batches and TC plans. |
| [resources/](resources/) | Owned resources, reconciliation, in-memory effect journal and BPF verification. |
| [supervisor/](supervisor/) | Linux event handling, process coordination, network effects, DNS transitions and deep sleep. |
| [shared/](shared/) | Headers shared with bpf2socks. Keep corresponding copies byte-identical. |

Start with [core/model.c](core/model.c) for supported combinations,
[core/config.c](core/config.c) for validation and [runtime/control.c](runtime/control.c)
for commands and wire formats. Follow a lifecycle change from
[runtime/lifecycle.c](runtime/lifecycle.c) through [runtime/runtime.c](runtime/runtime.c)
to [supervisor/supervisor.c](supervisor/supervisor.c).

## Change discipline

- Check the working tree and submodule revision before and after editing.
  Preserve unrelated local changes. Commit or push only on explicit request.
- Read the affected callers and failure paths first. Keep changes focused.
  Reuse existing helpers for errors, bounded text, ownership and cleanup.
- Follow [.clang-format](.clang-format) on changed C lines. Use C17, four-space
  indentation and a 100-column limit. Preserve include order and license headers.
- Include headers relative to the source root. Put public declarations in the
  owning module's header and keep private functions `static`. Follow the
  `system_` convention for local supervisor helpers.
- Keep policy and lifecycle decisions separate from Linux and Android effects.
  Use the existing backends so host checks can substitute clocks, I/O and processes.
- For native changes, compare revisions and sources across AsteriskNG,
  AsteriskBOX and AsteriskMETA. Check the corresponding configuration writers
  and control clients for compatibility. Keep the VPN path independent of ROOT.

## Invariants

- Acquire `@asteriskd.control` before touching ROOT network resources. Verify
  peer UID 0. Socket ownership enforces mutual exclusion across all three apps.
- Reconcile only the fixed [resource catalog](resources/owned_resources.c),
  including the shared `/sys/fs/bpf/asterisk` namespace. Keep resource names
  stable across apps and process restarts. Ignore legacy per-app resources.
  Never scan for, adopt or kill orphaned processes.
- Use `asteriskd.state` for telemetry only. Startup cleanup must work with
  no previous state or configuration. Keep the original sysctl, tethering
  and dnsmasq values in memory for best-effort restoration on graceful cleanup.
- Verify child identity and readiness before publishing `running`. Withdraw
  traffic before teardown. Preserve the distinction between automatic pause,
  an explicit cycle stop and supervisor shutdown.
- Keep deep sleep separate from service control. Only the core sleeps.
  Give stop and pause priority. Handle pending wakeups before reconciling
  the network. Disable sleep safely if monitoring becomes unavailable.
- For DNS enhancement, preserve the full Android UID, cache isolation and
  authenticated control. Check runtime capabilities and readiness before
  activation. Distinguish frame version, consumer version and capability revision.
- Keep control responses, watch events and state machine-readable. Use
  [core/log.c](core/log.c) for human-readable diagnostics. Keep routine
  polling and successful per-interface updates silent. Never expose secrets,
  configuration contents or private command arguments in logs or snapshots.
- Update the README when public behavior changes. Keep implementation notes
  close to the code and document the reason for non-obvious constraints.

## Build and verify

The Android parent builds the source tree as one PIE executable for API 26+
on `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64`. Its build collects C files
recursively. Keep host harnesses, test dependencies and outputs outside
this tree.

- For documentation changes, check relative links and run `git diff --check`.
- For native changes, start with host checks covering the changed behavior,
  including failure and cleanup paths. Run the parent Gradle wrapper from
  each affected app root. Exclude version-sync tasks to protect local changes.

```powershell
.\gradlew.bat :asteriskd:test :asteriskd:lintDebug :asteriskd:assembleDebug `
  :app:test :app:lintDebug :app:assembleDebug `
  -x :asteriskd:syncAsteriskdVersion -x :bpfmatcher:syncBpfMatcherVersion `
  -x :bpf2socks:syncBpf2SocksVersion -x :hevtun:syncHevSocks5TunnelVersion `
  -x :enhance:syncEnhanceVersion
```

Use a rooted emulator or authorized device for behavior that depends on
Android, kernel interfaces or SELinux. Select the target by serial, keep
SELinux enforcing and clean up only resources owned by the test.

| Change | Checks |
| --- | --- |
| Lifecycle or control | Start, status, watch, conflicting owner, failure and restart. Verify a resident supervisor survives `stop` and exits on `shutdown`. |
| Routing or matcher | Exercise affected modes with applicable IPv6 and matcher settings. Check rejected combinations, traffic and cleanup. |
| Deep sleep | Check unsupported-device fallback, busy traffic, freeze and wake, pause and stop. Verify traffic and the core PID on resume. |
| Mode selection or service orchestration | Verify that starting, running and stopping VPN performs no ROOT operations. |

Report the scope, results and untested boundaries. Distinguish host simulations,
emulator observations and physical-device verification.
