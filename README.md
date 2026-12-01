# `iploc`

Check your real public exit IP(s) and see where they are *actually* located — by comparing multiple GeoIP services side by side instead of trusting just one.

## Why `iploc`?

- **Local tools miss your real exit IP.** `ifconfig`, `ipconfig`, and `ip addr` only show local interfaces — not what websites see behind NAT, VPNs, or proxies.
- **GeoIP databases often disagree.** When IP addresses are leased or relocated, one provider may show the company's US office while another shows a server in Tokyo. `iploc` checks **8 providers at once**, highlights disagreements, and can verify the real location with `--deep` network checks.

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

# Look up a specific IP address or domain
iploc 108.165.201.139
iploc jp1.com

# Verify why providers disagree (ownership, geofeeds, BGP routes, latency)
iploc --deep 108.165.201.139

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
| `-d`, `--deep` | Cross-check ownership records, geofeeds, BGP routing, rDNS, and ping latency |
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

## License

MIT — see [LICENSE](./LICENSE).
