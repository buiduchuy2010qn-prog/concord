# Concord

Concord is a proxy core written in Rust. It reads Clash profiles, routes connections by rules through proxy groups to
an outbound protocol, and runs either on its own or inside an application over a control API. In its benchmarks it uses
much less memory than the Go cores it is compared with, usually spends less CPU per byte, and is faster on several
proxied, VPN and TUN paths. It also includes capabilities mihomo does not ship, notably HTTPS interception (MITM) with
Surge, Loon, Quantumult X and Stash modules, and a NaiveProxy outbound.

## Performance

- **Linux**: through SOCKS5, Concord matches or exceeds mihomo's throughput with less memory and, in most workloads,
  less CPU, and its OpenVPN and WireGuard outbounds carry more traffic for less CPU than mihomo's. On a direct TUN path
  it leads `sing-box` on bulk TCP transfers, in both throughput and CPU per byte, and in memory.
- **macOS**: through SOCKS5, Concord uses far less memory than mihomo and less CPU on proxied traffic, and `hysteria2`
  is also faster.
- **Android**: on a phone with a Qualcomm Snapdragon 888, Concord spends less CPU per byte and uses much less memory
  than both FlClash's Go (mihomo) core and `sing-box` (SFA). In the Android emulator, where the core rather than the
  link sets the rate, it matches or exceeds SFA's throughput.

[docs/performance.md](docs/performance.md) has the figures and how they were measured, including where Concord ties or
trails, and [what is not covered yet](docs/performance.md#not-covered-yet).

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
