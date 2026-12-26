# asteriskd

`asteriskd` is the Android ROOT supervisor shared by AsteriskNG, AsteriskBOX
and AsteriskMETA. It starts the proxy core and its helpers, manages network
rules and exposes a local control socket. Only one app can own the socket
at a time. VPN mode runs independently.

## Supported modes

| Owner | Core | Modes |
| --- | --- | --- |
| `asteriskng` | `xray` | `tproxy`, `tun2socks`, `bpf2socks` |
| `asteriskbox` | `sing-box` | `tproxy`, `tun`, `tun2socks`, `bpf2socks`, `ebpf` |
| `asteriskmeta` | `mihomo` | `tproxy`, `tun`, `tun2socks`, `bpf2socks` |

In `tproxy`, `tun2socks` and `bpf2socks`, the supervisor manages proxy rules.
The optional BPF matcher works with `tproxy` and `tun2socks`. When enabled,
it must pass startup verification.

In `tun` and standalone `ebpf`, the core manages proxy routing and policy.
A running service can therefore report `rules.active=false`.

## Usage

Run commands as root (UID 0). Replace `PATH` with the absolute path to the
configuration file published by the app.

| Command | Effect |
| --- | --- |
| `asteriskd start --config PATH` | Start the service immediately. |
| `asteriskd monitor --config PATH` | Wait for automatic actions with service control enabled. |
| `asteriskd boot --config PATH` | Start unless the current Wi-Fi connection matches a configured stop rule. |
| `asteriskd status` | Read the current owner, phase and runtime status. |
| `asteriskd watch` | Read an initial response and stream events until failure, stop or disconnect. |
| `asteriskd stop` | End the current service cycle. A resident supervisor keeps listening. |
| `asteriskd shutdown` | Stop the service and exit the supervisor. |

To check readiness, run `asteriskd watch --until-running`. It also returns
on `failed` or `stopped`, even in the initial snapshot. Check the reported
phase for `running` before using the service.

The abstract socket `@asteriskd.control` accepts root clients. Protocol v2
uses one JSON object per line. `status`, `stop` and `shutdown` each return
one response. The DNS integration uses separate [control commands](runtime/control.c)
and the [`enhancement-info` probe](asteriskd.c).

## Configuration

The app publishes a UTF-8 JSON file (up to 8 MiB) with `schemaVersion` set to `8`.
Unknown and duplicate keys are rejected. Only `statsApi` and `deepSleep`
may be omitted at the top level. Supply required nullable keys even when
their value is `null`.

- Set `owner`, `coreType` and `mode` using the combinations above.
- `coreExecutablePath`, `coreConfigPath`, `statePath` and `logPath` are
  top-level fields. The working directory is `core.workingDirectory`.
  Use normalized absolute paths.
- `modeOptions` requires `transparentPort` for `tproxy`, `tunnelName` for
  `tun` and `commandApiPort` for `ebpf`. Include all three keys and set
  unused fields to `null`.
- Set `helper.type` to `hev-socks5-tunnel` in `tun2socks` mode or
  `bpf2socks` in `bpf2socks` mode. Set `helper` to `null` in other modes.
- Under `network.appPolicy`, `directCidrPathV4` and `directCidrPathV6`
  are a pair of file paths for the matcher or `bpf2socks`. Set both to
  `null` when unused.

See the [configuration parser](core/config.c) for the full schema and
cross-field checks, including `serviceControl`, `dnsEnhancement`, `matcher`
and `runtimeEventReceiver`.

## Service control

With `serviceControl` enabled, Wi-Fi, schedule and lock screen rules can
start and stop the service. Lock screen control requires Android 13+ and
follows the keyguard state. Display power alone does not determine the lock state.

In supervisor-managed modes, an automatic stop removes traffic rules and
pauses the core. The next automatic start resumes the same core. In `tun`
and `ebpf`, an automatic stop ends the cycle so the core can release its
network state.
Explicit `stop` and `shutdown` always end the cycle, even when paused.

If the core or a required helper exits unexpectedly, the supervisor tears
down the cycle without automatically restarting the failed process.

## Deep sleep

Set `deepSleep` to `true` to opt in on Android 13+. The default is `false`.
During Deep Doze, the supervisor can suspend the idle core while keeping
traffic rules and helpers active. Incoming traffic or leaving deep idle
resumes the core. A service-control pause still requires a start action.

Device-specific power events can be missed and messages may be delayed.
If monitoring is unavailable, the service continues with deep sleep off
and logs a warning. The supervisor logs one summary per idle period if it
froze the core or skipped a freeze attempt. Multiple wakeups share that summary.

## Network behavior

- While Android validates a new network, the supervisor's supplemental
  routing rule can also carry unmarked traffic from other root processes.
- `network.disableSystemIpv6` disables IPv6, including IPv6 DNS transport,
  on eligible data networks. It excludes restricted networks such as IMS
  and the core's TUN. It cannot be combined with `network.enableIpv6`.
- Application-list DNS routing requires local DNS, a compatible enhancement
  module and a supervisor-managed mode. It classifies system resolver
  requests by application UID. App-owned DNS sockets follow normal policy.

Graceful cleanup attempts to restore shared system settings from memory.
After a crash or `SIGKILL`, some settings may need manual restoration.

## Logs and state

| File | Contents |
| --- | --- |
| `asteriskd.log` (`logPath`) | Supervisor events and diagnostics, one local-time text line per entry. |
| `error.log` | Core and bpf2socks standard output and errors. |
| `tun2socks.log` | HEV's own warning and error log. |
| `access.log` | Prepared for Xray. The core configuration controls access logging. |
| `asteriskd.state` (`statePath`) | JSON telemetry. Use `status` for a live snapshot. |

Child logs sit beside `logPath`. The supervisor log uses mode `0600` and
redacts the configured AGE secret.

## Build

The parent Android project builds this C17 executable with the NDK and
packages it as `libasteriskd.so`. See [AGENTS.md](AGENTS.md) for the source
layout, build tasks and verification guidance.

## License

[GPL-3.0](LICENSE)
