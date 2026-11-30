# `iploc`

A fast, cross-platform native Rust CLI for discovering your real public exit IPv4/IPv6 addresses, comparing multiple GeoIP providers, and verifying physical hosting location via RDAP, RFC 8805 geofeeds, and BGP routing signals.

## Why `iploc`?

1. **Local commands (`ipconfig`, `ifconfig`, `ip addr`) don't show your exit IP** when behind NAT, CGNAT, VPNs, or proxies.
2. **Single-provider GeoIP lookups often disagree.** IPv4 leasing and stale parent RFC 8805 geofeeds frequently cause half of GeoIP APIs to report an IP block's registration office (e.g., Utah, US) while the server physically sits elsewhere (e.g., Tokyo, JP).

`iploc` queries 8 balanced GeoIP pipelines concurrently by default (4 routing/MaxMind + 4 probe/WHOIS/independent DB, plus `ipgeolocation.io` automatically when `IPGEOLOCATION_KEY` is set), surfaces conflicts clearly, and verifies ground-truth signals with `--deep` (including Anycast detection across global BGP PoPs).

## Install

```bash
cargo install --path .
```

## Usage

```bash
# Check your current public exit IPv4 & IPv6 locations
iploc

# Compare providers for a specific IP or hostname
iploc 108.165.201.139
iploc jp1.com

# Deep verification (RDAP ownership, RFC 8805 geofeed, RIPEstat BGP & communities, rDNS, TCP RTT)
iploc --deep 108.165.201.139

# Compact one-line summary, IP-only, or JSON piping
iploc --short
iploc --ip-only -4
iploc --json 108.165.201.139 | jq .

# All providers, explicit proxy, or bypass system proxy
iploc --providers all 1.1.1.1
iploc --proxy socks5://127.0.0.1:1080
iploc --no-proxy -4
```

## Optional Environment Variables

- `IPGEOLOCATION_KEY` — optional API key that automatically enables `ipgeolocation.io` v3 in default runs
- `IPINFO_TOKEN` — optional Bearer token for higher `ipinfo.io` rate limits
- `IP2LOCATION_KEY` — optional API key for higher `api.ip2location.io` limits
- `NO_COLOR` — disable ANSI colors (or pass `--no-color`)

## Build & Test

```bash
cargo build --release
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test -- --ignored   # optional live network smoke test
```

See [DESIGN.md](./DESIGN.md) and [TECH.md](./TECH.md) for full architecture and specification details.
