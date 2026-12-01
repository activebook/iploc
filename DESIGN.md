# `iploc` — Product & UX Design Specification

## 1. Overview & Motivation

`iploc` is a fast, cross-platform native CLI written in **Rust** for discovering your true public exit IP(s) and determining their **real physical location**.

Existing IP-check tools fail in two common ways:
1. **Local commands (`ipconfig`, `ifconfig`, `ip addr`)** only inspect local network interfaces, missing NAT/CGNAT, VPNs, proxies, and dual-stack routing behavior.
2. **Single-provider online checkers** blindly trust one GeoIP database. Because IPv4 exhaustion has created a global IP-leasing market, a `/24` registered in the US (with a stale parent RFC 8805 geofeed) can be physically hosted in Tokyo—causing half of GeoIP APIs (and even Google Search) to report the wrong country.

`iploc` solves both problems:
- Discovers real outbound **IPv4 and IPv6** addresses via external endpoints (respecting or bypassing proxies as requested).
- Queries **multiple diverse geolocation providers concurrently** (spanning MaxMind/routing, active-probe, and WHOIS/geofeed pipelines).
- Computes a transparent **consensus** and immediately flags **location conflicts**.
- Provides a **`--deep` verification mode** that inspects ground-truth network signals—**RDAP ownership**, **RFC 8805 geofeeds (direct & parent)**, **BGP origin ASN & transit location communities**, **rDNS**, and **local latency**—to explain *where* an IP actually sits and *why* databases disagree.

---

## 2. Design Principles

1. **Instant clarity by default**: A human running `iploc` gets a clean, scannable, beautifully formatted report in ~1–2 seconds—never a wall of raw JSON.
2. **Honesty over false precision**: Never hide disagreement between providers. Surface conflicts clearly and explain *why* they occur.
3. **Unix-friendly composability**: First-class `--json` (stable schema, clean stdout) and `--short` (single-line) modes for piping, scripts, and shell prompts.
4. **Zero-config, zero-key out of the box**: Works immediately with no API keys required; optional environment variables unlock higher rate limits.
5. **Respect terminal etiquette**:
   - Spinners and progress indicators go to `stderr` **only** when `stderr` is an interactive TTY (never in `--json`, `--short`, or piped output).
   - Colors auto-disable when `stdout` is not a TTY, when `--no-color` is passed, or when `NO_COLOR` is set.
   - Graceful degradation if IPv6 is unavailable or individual providers fail/time out.

---

## 3. CLI Interface

### Synopsis

```text
iploc [OPTIONS] [TARGETS]...
```

### Positional Arguments

- `[TARGETS]...`: Zero or more IPv4 addresses, IPv6 addresses, or hostnames (e.g., `108.165.201.139`, `2606:4700:4700::1111`, `jp1.com`, or `-` to read targets line-by-line from `stdin`).
  - When **omitted**: `iploc` discovers the machine's current public exit IPv4 and IPv6 addresses and looks up each available address.
  - When a **hostname** is given: resolves its `A` and/or `AAAA` records (filtered by `-4`/`-6`), attributes the hostname in the target header (`from <host>` / `resolved_from`), and inspects the resolved IP(s).

### Flags & Options

| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--ipv4` | `-4` | off | Query/resolve IPv4 only. |
| `--ipv6` | `-6` | off | Query/resolve IPv6 only. |
| `--deep` | `-d` | off | Enable deep verification (RDAP, RFC 8805 geofeed, RIPEstat BGP & geo-communities, rDNS, TCP RTT). |
| `--short` | `-s` | off | Compact single-line output per IP (ideal for scripts/prompts). Mutually exclusive with `--json`. |
| `--json` | `-j` | off | Structured JSON output to `stdout`. Mutually exclusive with `--short`. |
| `--ip-only` | | off | Print discovered public exit IP(s) only and skip geolocation lookups. |
| `--providers <LIST>` | `-p` | default 8 | Comma-separated provider IDs (e.g., `ip-api,ipinfo,ipsb,geojs,ipguide,ipwhois,ip2location,iplocate`) or `all` (`ipgeolocation` / `ipapiis` auto-join if `IPGEOLOCATION_KEY` / `IPAPIIS_KEY` is set). |
| `--timeout <MS>` | `-t` | `3000` | Per-provider HTTP request timeout in milliseconds (`--deep` defaults to `5000` for RDAP/BGP if unset). |
| `--proxy <URL>` | | env | Route requests through an explicit HTTP, HTTPS, or SOCKS5 proxy (overrides `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`). |
| `--no-proxy` | | off | Ignore all system/environment proxies to inspect the direct connection. |
| `--verbose` | `-v` | off | Show extended columns (coordinates, timezone, failed/timed-out provider errors, raw latencies). |
| `--no-color` | | auto | Disable ANSI color output (also respects `NO_COLOR`). |
| `--list-providers` | | off | Print all supported providers, their data methodology, and exit. |
| `--help` | `-h` | | Print concise help text. |
| `--version` | `-V` | | Print version. |

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (at least one target IP was resolved and returned at least one provider result). |
| `1` | Runtime failure (e.g., exit IP discovery failed for all requested IP families, or all providers failed). |
| `2` | Usage / input error (invalid CLI flags, malformed IP address, unresolvable hostname). |

---

## 4. Output Modes & UX Mockups

### 4.1 Default Mode (Human-Friendly Rich Output)

The default layout is intentionally clean, airy, and scannable—inspired by modern Rust CLIs (`gh`, `uv`, `bat`, `doggo`):

1. **Header bar**: Target IP, version badge (`IPv4` / `IPv6`), source (`Exit IP` or `Target`), and rDNS hostname if known.
2. **Summary block**:
   - **Location**: Best-estimate `City, Region, Country (ISO)` with consensus badge (`UNANIMOUS`, `MAJORITY`, or `CONFLICT`).
   - **Network**: `ASN`, Organization / ISP, plus concise tags (`Hosting`, `Proxy`, `VPN`, `Mobile`) when flagged.
   - **Meta**: Timezone and representative coordinates.
3. **Conflict callout** *(only shown when providers disagree on country)*:
   - Clearly summarizes the split (e.g., `3 providers report Japan [MaxMind/routing] vs 3 report United States [WHOIS/geofeed]`).
   - Suggests `Tip: Run with --deep to verify via BGP routing, RDAP, and RFC 8805 geofeeds.`
4. **Provider Comparison Table**:
   - Borderless / minimal-rule table with aligned columns: `Provider`, `Source Type`, `Country`, `City / Region`, `ASN / Org`, `Latency`.
   - Matching consensus rows use subtle neutral styling; conflicting country rows are highlighted in amber/yellow; failed/timed-out providers appear dimmed (`timeout` / `rate-limited`) in `--verbose` or as a single footnote (`1 provider timed out; use -v for details`) to keep default output uncluttered.

#### Example 1: Self-Check (`iploc`) — Unanimous Result

```text
╭─ 34.122.135.21  [IPv4 · Exit IP]
│  Location   Council Bluffs, Iowa, United States (US)   ● UNANIMOUS (6/6)
│  Network    AS396982 · Google LLC                      [Hosting]
│  Details    America/Chicago · 41.2619, -95.8608
╰─────────────────────────────────────────────────────────────────────────

  PROVIDER      PIPELINE        COUNTRY  CITY / REGION          LATENCY
  ip-api        MaxMind/Hybrid  US       Council Bluffs, IA      142 ms
  ipsb          MaxMind         US       Council Bluffs, IA      188 ms
  geojs         MaxMind         US       Council Bluffs, IA      115 ms
  ipinfo        Probe/Hybrid    US       Council Bluffs, IA       94 ms
  ipwhois       WHOIS/Geofeed   US       Council Bluffs, IA      210 ms
  ip2location   Independent DB  US       Council Bluffs, IA      196 ms

  IPv6: unavailable (no outbound IPv6 route)
```

*(Note: When both IPv4 and IPv6 exist, both blocks render sequentially. When IPv6 is absent and the user didn't pass `-6`, show a single subtle muted line `IPv6: unavailable` rather than an error!)*

#### Example 2: Conflicting IP (`iploc 108.165.201.139`)

```text
╭─ 108.165.201.139  [IPv4 · Target]  (rDNS: jp1.com)
│  Location   CONFLICT: Japan (JP · 3) vs United States (US · 3)   ▲ SPLIT
│  Network    AS206264 · Amarutu Technology Ltd                    [Hosting · Proxy]
│  Details    Providers disagree across routing vs WHOIS/geofeed pipelines
╰─────────────────────────────────────────────────────────────────────────

  ! Location conflict detected:
    • 3/6 report Tokyo, Japan (JP)
    • 3/6 report Orem, Utah, United States (US)
    Tip: Run `iploc --deep 108.165.201.139` to verify via BGP, RDAP, and geofeeds.

  PROVIDER      PIPELINE        COUNTRY  CITY / REGION          LATENCY
  ip-api        MaxMind/Hybrid  JP       Tokyo, Tokyo            164 ms
  ipsb          MaxMind         JP       Tokyo, Tokyo            211 ms
  geojs         MaxMind         JP       Tokyo, Tokyo            132 ms
  ipinfo        Probe/Hybrid    US ⚠     Orem, Utah              108 ms
  ipwhois       WHOIS/Geofeed   US ⚠     Orem, Utah              243 ms
  ip2location   Independent DB  US ⚠     Orem, Utah              205 ms
```

#### Example 3: Deep Verification (`iploc --deep 108.165.201.139`)

Adds a structured **Deep Verification** section below the provider table:

```text
── Deep Verification ─────────────────────────────────────────────────────

  RDAP Ownership
    Allocation  108.165.201.0/24 · InterLIR LLC (US) · Updated 2026-05-13
    Parent      108.165.0.0/16   · Ace Data Centers, Inc. (Orem, UT, US)

  RFC 8805 Geofeed
    Direct      none published on 108.165.201.0/24
    Inherited   https://www.acedatacenter.com/geofeed.csv (from 108.165.0.0/16)
    Entry       108.165.201.0/24 -> US, US-UT, Orem, 84097  ⚠ Mismatches BGP

  BGP Routing (RIPEstat)
    Prefix      108.165.201.0/24 · Origin AS206264 (Amarutu Technology Ltd)
    Churn       4 origin ASNs in last 12 months (recent IP leasing activity)
    Geo Signals NTT AS2914 community 2914:1408 -> Tokyo, JP
                ISO numeric community 65102:392 -> Japan (JP)

  Network Signals
    rDNS (PTR)  jp1.com
    Local RTT   149 ms (TCP:443)

  Verdict
    ✓ Likely physically hosted in Tokyo, Japan (JP)
      Confirmed by BGP transit ingress (NTT Tokyo 2914:1408). US/Orem results
      trace to an unupdated parent RFC 8805 geofeed on 108.165.0.0/16.
```

---

### 4.2 Short Mode (`--short` / `-s`)

Designed for quick one-glance reading, shell scripts, tmux/starship status bars, or checking batches of IPs. One line per IP, tab- or cleanly-space-separated, no spinners, no headers:

- **Unanimous / Clear Majority**:
  ```text
  34.122.135.21  US  Council Bluffs, IA  AS396982
  ```
- **Conflict**:
  ```text
  108.165.201.139  CONFLICT(JP:3,US:3)  Tokyo / Orem  AS206264
  ```
- **Conflict with `--deep --short`** (resolved by deep verdict):
  ```text
  108.165.201.139  JP*  Tokyo  AS206264  (bgp:Tokyo,JP; geofeed:US)
  ```
  *(where `JP*` indicates deep-verified override)*
- **Dual-stack self check (`iploc -s`)**:
  ```text
  34.122.135.21  US  Council Bluffs, IA  AS396982
  2600:1901:0:1::1  US  Council Bluffs, IA  AS396982
  ```
- **IP-only (`iploc --ip-only`)**:
  ```text
  34.122.135.21
  ```
  *(If both IPv4 and IPv6 exist, prints IPv4 on line 1 and IPv6 on line 2; with `-4` or `-6`, prints a single line.)*

---

### 4.3 JSON Mode (`--json` / `-j`)

Designed for reliable piping into `jq`, Python, or CI scripts.
- Emits a single valid JSON object to `stdout` (pretty-printed when `stdout` is a TTY, compact single-line JSON when piped—or always pretty with valid JSON; standard pretty JSON is `jq`-safe and readable).
- Includes `"schema_version": 1` so downstream scripts can depend on field stability.
- Never writes spinners, warnings, or ANSI colors to `stdout`.

#### JSON Schema Example

```json
{
  "schema_version": 1,
  "generated_at": "2026-11-30T22:15:00Z",
  "results": [
    {
      "ip": "108.165.201.139",
      "version": 4,
      "source": "target",
      "hostname": "jp1.com",
      "consensus": {
        "status": "conflict",
        "country_code": null,
        "country": null,
        "region": null,
        "city": null,
        "latitude": null,
        "longitude": null,
        "timezone": null,
        "asn": 206264,
        "org": "Amarutu Technology Ltd",
        "flags": {
          "hosting": true,
          "proxy": true,
          "vpn": false,
          "mobile": false
        },
        "country_votes": [
          { "country_code": "JP", "country": "Japan", "count": 3, "cities": ["Tokyo"] },
          { "country_code": "US", "country": "United States", "count": 3, "cities": ["Orem"] }
        ],
        "responded": 6,
        "queried": 6
      },
      "providers": [
        {
          "id": "ip-api",
          "pipeline": "maxmind_hybrid",
          "ok": true,
          "latency_ms": 164,
          "country_code": "JP",
          "country": "Japan",
          "region": "Tokyo",
          "city": "Tokyo",
          "postal": "100-0001",
          "latitude": 35.6836,
          "longitude": 139.7492,
          "timezone": "Asia/Tokyo",
          "asn": 206264,
          "org": "InterLIR LLC",
          "isp": "Ace Data Centers",
          "reverse_dns": "jp1.com",
          "flags": { "hosting": true, "proxy": true, "vpn": null, "mobile": false },
          "error": null
        }
      ],
      "deep": null
    }
  ]
}
```
*(When `--deep` is passed, `"deep"` is populated with `rdap`, `geofeed`, `bgp`, `network`, and `verdict` objects instead of `null`.)*

---

## 5. Consensus & Conflict Resolution Rules

1. **Country-Level Grouping**: Normalize all provider `country_code` values to uppercase ISO 3166-1 alpha-2 (e.g., `JP`, `US`).
2. **Consensus Status**:
   - `unanimous`: All responding providers (≥ 2) agree on `country_code`.
   - `single`: Only 1 provider responded.
   - `majority`: Top `country_code` has strictly > 50% of votes **and** at least 2 more votes than the runner-up (e.g., 5 vs 1, or 4 vs 1).
   - `conflict`: Tie or close split (e.g., 3 vs 3, 4 vs 2, 2 vs 1).
3. **City & Coordinates Selection** (when `unanimous` or `majority`):
   - Pick the most frequent normalized city among providers agreeing with the winning country (tie-break by provider priority: `ipinfo` > `ip-api` > `ipsb` > `geojs` > `ip2location` > `ipwhois`).
   - Use median latitude/longitude of agreeing providers to avoid outliers.
4. **ASN & Flags**:
   - Most frequent valid ASN across providers (or RIPEstat BGP origin ASN in `--deep` mode, which is authoritative).
   - Boolean risk flags (`hosting`, `proxy`, `vpn`, `mobile`): `true` if any provider explicitly reports `true`, `false` if at least one reports `false` and none report `true`, otherwise `null`.
5. **Deep Verdict (`--deep`)**:
   - **BGP Geo-Communities** (e.g., NTT `2914:1408` = Tokyo, JP) are treated as **high-confidence physical evidence** because transit carriers stamp them at the router ingress PoP.
   - If a **parent-inherited RFC 8805 geofeed** matches the losing/conflicting provider camp while BGP geo-communities match the other camp, `iploc` explicitly explains that the conflict is caused by a **stale/inherited parent geofeed**.
   - If BGP geo-communities are not present, `iploc` still reports RDAP reallocation status, ASN churn count, geofeed provenance, and local RTT so the user has full diagnostic visibility.

---

## 6. Edge Cases & Polish

- **Private / Bogon / Loopback IPs** (`127.0.0.1`, `192.168.1.1`, `10.0.0.1`, `::1`, `fe80::1`, `fc00::/7`): Detect locally *before* making any HTTP requests and immediately print a helpful message (e.g., `192.168.1.1 is a private (RFC 1918) LAN address — it has no public geolocation. Run 'iploc' without arguments to check your public exit IP.`).
- **Rate Limits (`HTTP 429`) & Timeouts**: Never crash the whole run if one provider rate-limits or times out. Mark that provider failed and compute consensus from remaining providers.
- **No IPv6 Connectivity**: On IPv4-only networks (like many VMs/Wi-Fi networks), fail fast on IPv6 discovery without stalling the IPv4 report, and show a clean one-line notice.
- **Proxy Awareness**: If `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` or `--proxy` is active, display a subtle indicator (e.g., `via proxy socks5://127.0.0.1:1080`) so the user knows *which* exit path they are testing.
- **Multiple Targets**: Deduplicate identical IPs while preserving input order; respect concurrency limits so batch lookups don't hammer free APIs.
