<div align="center">

# 🦀 Concord (Modified Fork)

**High-performance Rust Clash proxy core powering [`buiduchuy2010qn-prog/FlClash`](https://github.com/buiduchuy2010qn-prog/FlClash) — with rootless Anti-DPI, secondary Tether TUN &amp; 4G/5G hardening.**

<p align="center">
  <img src="https://img.shields.io/badge/Core-Rust-EA580C?style=flat-square&logo=rust&logoColor=white" alt="Rust Core" />
  <a href="https://github.com/buiduchuy2010qn-prog/FlClash"><img src="https://img.shields.io/badge/Powers-FlClash_Fork-3B82F6?style=flat-square" alt="Powers FlClash" /></a>
  <img src="https://img.shields.io/badge/Platforms-Android_%C2%B7_Win_%C2%B7_Linux_%C2%B7_macOS-0F766E?style=flat-square" alt="Cross-platform" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-2563EB?style=flat-square" alt="GPL-3.0-or-later" /></a>
  <a href="https://github.com/concord-net/concord"><img src="https://img.shields.io/badge/Upstream-concord--net%2Fconcord-1E293B?style=flat-square&logo=github&logoColor=white" alt="Upstream" /></a>
</p>

<p align="center">
  <a href="https://github.com/buiduchuy2010qn-prog/FlClash">🚀 FlClash App</a> ·
  <a href="#highlights">✨ Highlights</a> ·
  <a href="#performance">⚡ Benchmarks</a> ·
  <a href="#build-and-run">🛠️ Build &amp; Run</a> ·
  <a href="./SECURITY.md">🛡️ Security</a> ·
  <a href="./THIRD_PARTY_NOTICES.md">📜 Third-Party Notices</a>
</p>

</div>

> [!NOTE]
> **Fork &amp; Attribution Notice (GNU GPL-3.0-or-later):**
> This repository is an independent modified fork of **[concord-net/concord](https://github.com/concord-net/concord)** maintained by **Bùi Đức Huy (`@buiduchuy2010qn-prog`)** as the embedded Rust proxy core for **[buiduchuy2010qn-prog/FlClash](https://github.com/buiduchuy2010qn-prog/FlClash)**. Key fork additions include a dedicated secondary Tether TUN interface for VPN Wi-Fi Hotspot sharing, rootless anti-DPI (Decoy SNI, TLS ClientHello fragmentation, raw TCP split), and 4G/5G keep-alive &amp; DNS hardening. All upstream copyrights and third-party notices remain intact in [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

# Concord

Concord is a proxy core written in Rust. It reads Clash profiles, routes connections by rules through proxy groups to
an outbound protocol, and runs either on its own or inside an application over a control API. Across its published
benchmarks against the Go cores mihomo and `sing-box`, it averages 21% more throughput, 34% less CPU for the same work
and 55% less memory; the worst single result among those three is 19.4% more CPU per GB than `sing-box`, on UDP
request/response over Linux TUN (see [Performance](#performance)). It also includes capabilities mihomo does not ship,
notably HTTPS interception (MITM) with Surge, Loon, Quantumult X and Stash modules, and a NaiveProxy outbound.

## Highlights

- **Your existing Clash profiles, with stricter handling.** Clash rules, proxy groups (including `smart`), providers
  and DNS. A node Concord cannot build or does not support is set aside with a structured warning (`concord -t`)
  instead of failing the whole profile.
- **HTTPS interception (MITM) and module compatibility** *(not in mihomo)*. Optional MITM for listed hosts, with
  header, URL and body rewrites (`jq` filters, Map Local and request-body mocks), QuickJS scripts (`http-request`,
  `http-response`, `rule` and `dns`), `URL-REGEX`, `USER-AGENT` and `SCRIPT` rules, REJECT variants, and native reading
  of Surge `.sgmodule`, Loon plugins, Quantumult X snippets and Stash `.stoverride`.
- **Broad protocol coverage and server inbounds.** Outbounds: Shadowsocks, ShadowsocksR, VMess, VLESS with REALITY,
  Trojan, AnyTLS, Snell (up to v6), Hysteria, Hysteria2, TUIC, ShadowQUIC, mieru, WireGuard (with AmneziaWG options),
  OpenVPN, MASQUE, Tailscale, NaiveProxy *(not in mihomo)*, Gost relay, SSH, SOCKS5 and HTTP; over WebSocket, gRPC,
  HTTP/2, HTTPUpgrade, xhttp, ShadowTLS, JLS, gost-plugin and sing-mux; with ECH and browser TLS fingerprints. The same
  executable also runs protocol server inbounds (`listeners` for Shadowsocks, VMess, VLESS with Vision, Trojan, AnyTLS,
  TUIC, Hysteria2 with masquerade, ShadowTLS v1–v3, sing-mux and Mux.Cool).
- **Built-in TUN.** A single native Rust userspace TCP/IP stack (CUBIC, Reno and BBR) on macOS, Linux, Windows and
  Android, beside mixed, HTTP, SOCKS, redirect and TProxy listeners.
- **Control and embedding API.** JSON-RPC 2.0 with live streams, described by [`schema/api.json`](schema/api.json), and
  the Clash REST API for dashboards such as metacubexd, zashboard and yacd.

## Performance

| Platform and path | Compared with | Throughput | CPU | Memory | Worst single result |
|---|---|---|---|---|---|
| Linux, SOCKS5 port | mihomo | +17% | -25% | -49% | +3.1% CPU, `ss-aes128` upload (tie) |
| Linux, OpenVPN outbound | mihomo | +51% | -53% | -53% | none behind |
| Linux, WireGuard outbound | mihomo | +29% | -40% | — | none behind |
| Linux, TUN, `direct` | `sing-box` | +30% | -12% | -64% | +19.4% CPU, UDP request/response |
| macOS, SOCKS5 port | mihomo | +11% | -35% | -67% | -7.8% new connections/s, `direct` (not judged) |
| Android (Snapdragon 888), `direct` | FlClash's mihomo core | — | -45% | -55% | none behind |
| Android (Snapdragon 888), proxied | FlClash's mihomo core | — | -31% | -49% | none behind |
| Android (Snapdragon 888), proxied | SFA (`sing-box`) | — | -43% | -45% | none behind |
| Android emulator | SFA (`sing-box`) | +8% | -13% | -42% | -12.7% upload throughput, MTU 9000 (tie) |

Geometric mean of Concord-to-other ratios over the row's published results, ties and deficits included (the opening
figures take all rows together); throughput and CPU cover bytes, transactions and new connections, CPU is the measured
core's own, not the proxy server's, and latency, fairness and the phone's link-bound rates are left out. Figures, method
and [what is not covered yet](docs/performance.md#not-covered-yet): [docs/performance.md](docs/performance.md).

## Platforms

| Platform | Architectures | Form |
|---|---|---|
| macOS | arm64, x86_64 | Executable `concord` |
| Linux | arm64, x86_64 | Executable `concord` |
| Windows | arm64, x86_64 | Executable `concord.exe` |
| Android | arm64, armv7, x86_64 | Library `libconcord.so` |

## Build And Run

```sh
git clone https://github.com/concord-net/concord
cd concord
cargo build --release -p concord-desktop
target/release/concord run -c config.yaml
```

| Option | Meaning |
|---|---|
| `-c`, `--config <file>` | The Clash profile to run (default: `config.yaml` in the home directory) |
| `-d`, `--directory <dir>` | The home directory (default: `~/.config/concord`) |
| `-h`, `--help` | Print the options |

To validate a profile without running it and print JSON warnings, run `concord -t -c <file>` (add `--android` to check
it as the Android build loads it).

[docs/usage.md](docs/usage.md) covers building on Windows, running as a server, the home directory, geodata, reloading
and dashboards.

Applications can also embed Concord, as a child process on desktop or as `libconcord.so` on Android, and drive it
through the JSON-RPC API. [FlClash](https://github.com/chen08209/FlClash) is built this way.

## Compatibility

[docs/compatibility.md](docs/compatibility.md) lists where Concord differs from mihomo.

## License

GPL-3.0-or-later; see [LICENSE](LICENSE). Code and designs taken from other projects are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

