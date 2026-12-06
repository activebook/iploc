# `iploc`

Check your real public exit IP(s) and see where they are *actually* located — by comparing multiple GeoIP services side by side instead of trusting just one.

## Why `iploc`?

- **Local tools miss your real exit IP.** `ifconfig`, `ipconfig`, and `ip addr` only show local interfaces — not what websites see behind NAT, VPNs, or proxies.
- **GeoIP databases often disagree.** When IP addresses are leased or relocated, one provider may show a US office while another shows Tokyo—or providers may split across US states or Chinese provinces. `iploc` checks **8 providers at once**, clusters locations by great-circle distance, and automatically adjudicates large splits (`>= 300 km`) via speed-of-light latency probing (Globalping ICMP/TCP with Check-Host.cc worldwide fallback, RIPE IPmap) and BGP routing.

## Install

Download a prebuilt binary from [GitHub Releases](https://github.com/activebook/iploc/releases), or build from source with Cargo:

```bash
cargo install --git https://github.com/activebook/iploc
```

**Android (Termux):** Download `iploc-*-aarch64-linux-android.tar.gz` from [Releases](https://github.com/activebook/iploc/releases), extract it, and move `iploc` into `$PREFIX/bin`:

```bash
tar xzf iploc-*-aarch64-linux-android.tar.gz
mv iploc-*-aarch64-linux-android/iploc $PREFIX/bin/
iploc
```

## Quick Examples

```bash
# Check your current public IPv4 & IPv6 exit locations
iploc

# Look up an IP or domain (automatically adjudicates conflicts >= 300 km)
iploc 108.165.201.139
iploc jp1.com

# Force full verification (Globalping, Check-Host.cc fallback, RIPE IPmap, BGP, local TCP RTT) or skip auto-verify
iploc --deep 1.1.1.1
iploc --no-verify 108.165.201.139

# Quick one-line output, IP address only, or JSON
iploc -s
iploc --ip-only -4
iploc --json 1.1.1.1 | jq .

# Query all 13 supported providers, or pick specific ones
iploc --providers all 58.30.0.0
iploc -p ipapiis,ip9 58.30.0.0

# Test through a proxy, or bypass your system proxy
iploc --proxy socks5://127.0.0.1:1080
iploc --no-proxy
```

## Useful Flags

| Flag | What it does |
| :--- | :--- |
| `-4`, `-6` | Check IPv4 only or IPv6 only |
| `-d`, `--deep` | Force deep verification (Globalping latency probing, Check-Host.cc worldwide sweep fallback, RIPE IPmap, BGP routing, rDNS, local TCP RTT) |
| `--no-verify` | Skip automatic active verification on conflicts (`>= 300 km`) |
| `-s`, `--short` | Compact one-line summary per IP |
| `-j`, `--json` | Machine-readable JSON output |
| `--ip-only` | Print only your public exit IP(s) |
| `-p`, `--providers` | Choose providers (comma-separated) or `all` (`--list-providers` to see all 13) |
| `--proxy` / `--no-proxy` | Route lookups via an HTTP/SOCKS5 proxy, or ignore environment proxies |
| `-v`, `--verbose` | Show extra details, coordinates, and any failed provider messages |

## Optional API Keys

`iploc` works out of the box with **no API keys required**. If you have free keys for higher limits or extra security signals, set them as environment variables:

- `IPAPIIS_KEY` — automatically adds `ipapi.is` (with VPN/hosting/anycast detection) to default runs
- `IPGEOLOCATION_KEY` — automatically adds `ipgeolocation.io` to default runs
- `IPINFO_TOKEN` — higher rate limits for `ipinfo.io`
- `IP2LOCATION_KEY` — higher rate limits for `ip2location.io`

## Documentation

- [ALGO.md](./ALGO.md) — Detailed spatial clustering, active latency probing, and speed-of-light adjudication algorithm
- [DESIGN.md](./DESIGN.md) — CLI interface, output modes, and UX specification
- [TECH.md](./TECH.md) — Architecture, dependencies, and testing guide

## License

MIT — see [LICENSE](./LICENSE).
