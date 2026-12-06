# `iploc` — Product & UX Design Specification

## 1. Overview & Motivation

`iploc` is a fast, cross-platform native CLI written in **Rust** for discovering your true public exit IP(s) and determining their **real physical location**.

Existing IP-check tools fail in two common ways:
1. **Local commands (`ipconfig`, `ifconfig`, `ip addr`)** only inspect local network interfaces, missing NAT/CGNAT, VPNs, proxies, and dual-stack routing behavior.
2. **Single-provider online checkers** blindly trust one GeoIP database. Because IPv4 exhaustion has created a global IP-leasing market, a `/24` registered in the US (with a stale WHOIS/geofeed record) can be physically hosted in Tokyo—causing half of GeoIP APIs to report the wrong country. Even within the same country (such as different US states or Chinese provinces), databases frequently disagree by 1,000+ km.

`iploc` solves both problems:
- Discovers real outbound **IPv4 and IPv6** addresses via external endpoints (respecting or bypassing proxies as requested).
- Queries **multiple diverse geolocation providers concurrently** (spanning MaxMind/routing, active-probe, and WHOIS/geofeed pipelines).
- Clusters provider locations by **great-circle (Haversine) distance**, filtering synthetic country centroids and flagging cross-country, intra-country regional (`>= 300 km`), and cross-border metro splits.
- **Automatically adjudicates conflicts (`>= 300 km`)**—or runs on demand with `--deep`—using physics-based speed-of-light validation from keyless **Globalping** probes (`ICMP` -> `TCP:443` -> `TCP:80`), keyless **Check-Host.cc** worldwide sweeps (fallback & third-location locator), **RIPE IPmap**, **RIPEstat BGP communities**, **rDNS hints**, and **local TCP connect/RST RTT**.

---

## 2. Design Principles

1. **Instant clarity by default**: A human running `iploc` gets a clean, scannable report in ~0.5–1 second when providers agree, and automatic active verification (~2–3 seconds) only when a spatial conflict (`>= 300 km`) occurs (opt out anytime via `--no-verify`).
2. **Honesty over false precision**: Never hide disagreement between providers or average split coasts into a nonexistent midpoint. Surface conflicts and regional splits clearly.
3. **Unix-friendly composability**: First-class `--json` (stable schema, clean stdout) and `--short` (single-line) modes for piping, scripts, and shell prompts.
4. **Zero-config, zero-key out of the box**: Works immediately with no API keys required; optional GeoIP environment variables unlock higher rate limits.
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
| `--deep` | `-d` | off | Force deep verification (Globalping latency probing, Check-Host.cc fallback, RIPE IPmap, RIPEstat BGP, rDNS, local TCP RTT). |
| `--no-verify` | | off | Skip automatic active verification on conflicts (`>= 300 km`). Mutually exclusive with `--deep`. |
| `--short` | `-s` | off | Compact single-line output per IP (ideal for scripts/prompts). Mutually exclusive with `--json`. |
| `--json` | `-j` | off | Structured JSON output to `stdout`. Mutually exclusive with `--short`. |
| `--ip-only` | | off | Print discovered public exit IP(s) only and skip geolocation lookups. |
| `--providers <LIST>` | `-p` | default 8 | Comma-separated provider IDs or `all` (`ipgeolocation` / `ipapiis` auto-join if keyed). |
| `--timeout <MS>` | `-t` | `3000` | Per-provider HTTP request timeout in milliseconds (`--deep` defaults to `5000` for active/BGP verification). |
| `--proxy <URL>` | | env | Route requests through an explicit HTTP, HTTPS, or SOCKS5 proxy (overrides `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`). |
| `--no-proxy` | | off | Ignore all system/environment proxies to inspect the direct connection. |
| `--verbose` | `-v` | off | Show extended columns (coordinates, ASN, failed/timed-out provider errors) and all active probe rows. |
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

The default layout is intentionally clean, airy, and scannable:

1. **Header bar**: Target IP, version badge (`IPv4` / `IPv6`), source (`Exit IP` or `Target`), and rDNS hostname if known.
2. **Summary block**:
   - **Location**: Best-estimate `City, Region, Country (ISO)` with consensus badge (`UNANIMOUS`, `MAJORITY`, `SPLIT`, or `REGION SPLIT`).
   - **Network**: `ASN`, Organization / ISP, plus concise tags (`Hosting`, `Proxy`, `VPN`, `Mobile`) when flagged.
   - **Meta**: Timezone and representative cluster coordinates (or conflict spread in km).
3. **Conflict / Regional Split callout** *(only shown on conflicts)*:
   - Clearly summarizes competing country votes or intra-country regional clusters and km spread.
4. **Provider Comparison Table**:
   - Aligned columns: `Provider`, `Pipeline`, `Country`, `City / Region`, `Latency` (plus `ASN / Coords` with `-v`).
   - Conflicting countries or cities `>= 300 km` from the adjudicated verdict are marked with `⚠`.
5. **Verification Section** *(auto-triggered on conflicts `>= 300 km`, or forced with `--deep`)*:
   - Shows titled `Active Latency` table (`PROBE`, `ASN`, `RTT`, `MAX RADIUS`), compact `Routing & Passive Signals` (prefix/churn summary, summarized BGP ingress + IPmap + local probe, with raw community tokens moved to `-v`), and a two-tier `Verdict` (bold colored headline + dimmed explanation).

#### Example: Conflicting IP (`iploc 108.165.201.139`, auto-verified)

```text
╭─ 108.165.201.139  [IPv4 · Target]  (rDNS: jp1.com)
│  Location   CONFLICT: Japan (JP · 4) vs United States (US · 4)   ▲ SPLIT
│  Network    AS206264 · Amarutu Technology Ltd                    [Hosting · Proxy]
│  Details    Providers disagree across GeoIP pipelines (8855 km spread)
╰─────────────────────────────────────────────────────────────────────────

  ! Location conflict detected:
    • 4/8 report Tokyo, Japan (JP)
    • 4/8 report Orem / Provo, United States (US)

  PROVIDER      PIPELINE        COUNTRY  CITY / REGION          LATENCY
  ip-api        MaxMind/Hybrid  JP       Tokyo, Tokyo            164 ms
  ipsb          MaxMind         JP       Tokyo, Tokyo            211 ms
  geojs         MaxMind         JP       Tokyo, Tokyo            132 ms
  ipguide       BGP/Hybrid      JP       Tokyo                   140 ms
  ipinfo        Probe/Hybrid    US ⚠     Orem, Utah              108 ms
  ipwhois       WHOIS/Geofeed   US ⚠     Orem, Utah              243 ms
  ip2location   Independent DB  US ⚠     Orem, Utah              205 ms
  iplocate      WHOIS/Geofeed   US ⚠     Orem, Utah              190 ms

── Verification (Auto) ───────────────────────────────────────────────────

  Active Latency (Globalping · ICMP)
    PROBE             ASN             RTT  MAX RADIUS
    Tokyo, JP         AS3258      1.48 ms  <= 151 km
    Ogden, UT         AS18450   102.38 ms  <= 10453 km

  Routing & Passive Signals
    BGP Prefix   108.165.201.0/24 · AS206264 (5 ASNs in 12m — active leasing)
    BGP Ingress  Tokyo, JP (via NTT)
    Local Probe  149 ms (TCP:443) · rDNS: jp1.com

  Verdict
    ✓ Likely physically hosted in Tokyo, Japan (JP)
      Tokyo, JP measured 1.48 ms vs 102.38 ms from Ogden, UT via
      Globalping ICMP. Ogden, UT measured 102.38 ms (speed-of-light limit ...).
      Corroborated by BGP ingress (Tokyo, JP).
```

---

### 4.2 Short Mode (`--short` / `-s`)

Designed for quick one-glance reading, shell scripts, or batch checks:

- **Unanimous / Clear Majority**:
  ```text
  34.122.135.21  US  Council Bluffs, Iowa  AS396982
  ```
- **Conflict with `--no-verify`**:
  ```text
  108.165.201.139  CONFLICT(JP:4,US:4)  Tokyo / Orem  AS206264
  ```
- **Regional Split with `--no-verify`**:
  ```text
  110.242.68.66  CN(SPLIT)  Baoding / Chengde / Shanghai  AS4837
  ```
- **Adjudicated Conflict (`*` suffix)**:
  ```text
  108.165.201.139  JP*  Tokyo  AS206264  (icmp:1.5ms Tokyo,JP; bgp:Tokyo,JP)
  ```
- **Anycast**:
  ```text
  1.1.1.1  ANYCAST  Multi-PoP  AS13335  (ipmap_anycast)
  ```
- **IP-only (`iploc --ip-only`)**:
  ```text
  34.122.135.21
  ```

---

### 4.3 JSON Mode (`--json` / `-j`)

Emits a single valid, ANSI-free JSON document with `"schema_version": 1`.
Each target includes `consensus` (including `clusters`, `max_distance_km`, `cross_border_metro`), `providers`, and `deep` (populated when auto-verified or `--deep` is passed, containing `auto_triggered`, `active_probe`, `ipmap`, `bgp`, `network`, and `verdict`).

---

## 5. Spatial Clustering, Consensus & Adjudication Rules

1. **Country-Centroid Filtering & Metro Clustering (`src/geo.rs`)**:
   - Exclude Null Island, country-only records, and known synthetic country centroids (e.g., China `34.77, 113.72`, US `37.75, -97.82`) before computing distances.
   - Cluster providers in the same country within **150 km** (`METRO_MERGE_RADIUS_KM`) via Haversine great-circle distance.
   - Cross-border neighbors `< 150 km` apart (e.g., Hong Kong vs Shenzhen) stay in separate country clusters with `cross_border_metro = true` and skip ping adjudication (unresolvable below jitter).
2. **Consensus Status**:
   - `unanimous`: Single country and either single cluster or spread `< 300 km`.
   - `single`: Only 1 provider responded.
   - `majority`: Top country (or top cluster within a single country) has strictly `> 50%` of votes **and** at least 2 more votes than the runner-up.
   - `regional_conflict`: All providers agree on one country, yet clusters are separated by `>= 300 km` without a strict majority.
   - `conflict`: Competing countries with no strict majority.
3. **Auto-Verification Trigger**:
   - Automatically triggers when `max_distance_km >= 300 km` (for `conflict`, `regional_conflict`, or `majority` with `>= 2` distant dissenters) or `cross_border_metro == true`, unless `--no-verify` is passed.
4. **Physics-Based Verdict (`src/deep/adjudicate.rs`)**:
   - **Anycast First**: Disjoint active speed-of-light disks (`> 1000 km`), RIPE IPmap (`anycast == true`, `>= 3` clusters), or BGP communities in `>= 3` countries.
   - **Speed-of-Light Refutation**: Using fiber optical ceiling `102.1 km/ms` (`+ 150 km` tolerance), eliminate any candidate cluster physically unreachable given observed probe RTTs; score remaining candidates by effective RTT (`r - d / 68.0`) and global residual.
   - **Third-Location Locator / Warning**: When all candidates are refuted or the closest probe shows elevated RTT (`> 40 ms` hosting / `> 55 ms` general), run one keyless worldwide Check-Host.cc sweep to pinpoint the actual hosting country/region (or downgrade confidence with a warning if no nearby node exists).
   - **Passive Fallback**: Fall back to BGP transit communities, RIPE IPmap cached latency, or uncontested consensus when active probes are blocked/unavailable.

---

## 6. Edge Cases & Polish

- **Private / Bogon / Loopback IPs** (`127.0.0.1`, `192.168.1.1`, `10.0.0.1`, `::1`, `fe80::1`, `fc00::/7`): Detect locally *before* making any HTTP requests and immediately print a helpful message (e.g., `192.168.1.1 is a private (RFC 1918) LAN address — it has no public geolocation. Run 'iploc' without arguments to check your public exit IP.`).
- **Rate Limits (`HTTP 429`) & Timeouts**: Never crash the whole run if one provider rate-limits or times out. Mark that provider failed and compute consensus from remaining providers.
- **No IPv6 Connectivity**: On IPv4-only networks (like many VMs/Wi-Fi networks), fail fast on IPv6 discovery without stalling the IPv4 report, and show a clean one-line notice.
- **Proxy Awareness**: If `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` or `--proxy` is active, display a subtle indicator (e.g., `via proxy socks5://127.0.0.1:1080`) so the user knows *which* exit path they are testing.
- **Multiple Targets**: Deduplicate identical IPs while preserving input order; respect concurrency limits so batch lookups don't hammer free APIs.
