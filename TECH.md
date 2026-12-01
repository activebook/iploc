# `iploc` — Technical Architecture & Specification

## 1. Tech Stack & Toolchain

- **Language**: Rust (Edition **2024**, MSRV `1.85+`; verified on `rustc 1.100.0`)
- **TLS**: Pure Rust **`rustls`** (`reqwest` with `default-features = false, features = ["rustls", "charset", "http2", "system-proxy", "json", "socks", "gzip"]`) — **never** use OpenSSL / `native-tls`, ensuring smooth cross-platform builds across Linux, macOS, and Windows.
- **Async Runtime**: `tokio` (`rt-multi-thread`, `macros`, `time`, `net`, `io-std`)
- **Cross-Platform Targets**:
  - `x86_64-unknown-linux-gnu` / `x86_64-unknown-linux-musl`
  - `aarch64-unknown-linux-gnu` / `aarch64-unknown-linux-musl`
  - `x86_64-apple-darwin` / `aarch64-apple-darwin`
  - `x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`

### Dependencies (`Cargo.toml`)

Keep dependencies lean and well-maintained:

| Crate | Features / Purpose |
| :--- | :--- |
| `clap` | `derive`, `env` — CLI parsing, help text, version, mutual-exclusion groups |
| `tokio` | `rt-multi-thread`, `macros`, `time`, `net`, `io-std` — concurrent HTTP, DNS, TCP RTT |
| `reqwest` | `default-features = false`, `rustls`, `charset`, `http2`, `system-proxy`, `json`, `socks`, `gzip` — HTTP/HTTPS/SOCKS5 client |
| `serde` | `derive` — serialization/deserialization |
| `serde_json` | JSON parsing & `--json` output |
| `thiserror` | Strongly typed library/CLI error enum (`IplocError`) with exit-code mapping |
| `futures` | `join_all` / concurrent provider execution |
| `ipnet` | Parsing & matching CIDR prefixes in RFC 8805 geofeeds |
| `hickory-resolver` | Async cross-platform PTR (rDNS) and A/AAAA resolution |
| `owo-colors` | `supports-colors` — zero-alloc ANSI colors honoring `NO_COLOR` & TTY |
| `indicatif` | Clean stderr spinner in interactive TTY default mode only |
| `chrono` | `clock`, `serde` — ISO-8601 UTC timestamp for `--json` (`generated_at`) |
| `is-terminal` (or `std::io::IsTerminal`) | Use `std::io::IsTerminal` (stable in Rust std!) — no extra crate needed |

**Dev-dependencies**:
- `wiremock` — deterministic offline HTTP mock tests for every provider, discovery endpoint, RDAP, geofeed, and RIPEstat
- `assert_cmd` + `predicates` — end-to-end CLI binary flag & output tests

---

## 2. Project Structure

Split the crate into a **testable library** (`src/lib.rs`) and a **thin CLI entrypoint** (`src/main.rs`):

```text
iploc/
├── AGENT.md
├── DESIGN.md
├── TECH.md
├── Cargo.toml
├── Cargo.lock
├── .github/
│   └── workflows/
│       └── ci.yml                 # lint, test, cross-platform build matrix
├── src/
│   ├── main.rs                    # CLI entrypoint, TTY/spinner wiring, exit codes
│   ├── lib.rs                     # Public library exports & high-level orchestrator
│   ├── cli.rs                     # clap structs, validation, Target parsing
│   ├── model.rs                   # Core domain models (ProviderResult, Consensus, DeepInfo, Report)
│   ├── classify.rs                # Private/bogon/loopback/CGNAT/link-local IP detection
│   ├── http.rs                    # reqwest Client builder (IPv4/IPv6 bind, proxy, timeout, UA)
│   ├── discovery.rs               # Public exit IPv4 & IPv6 discovery with fallback endpoints
│   ├── consensus.rs               # Voting, conflict detection, median coords, ASN/flag merging
│   ├── providers/
│   │   ├── mod.rs                 # GeoProvider trait, ProviderRegistry, parallel runner
│   │   ├── ip_api.rs              # ip-api.com
│   │   ├── ipsb.rs                # api.ip.sb
│   │   ├── geojs.rs               # get.geojs.io
│   │   ├── ipinfo.rs              # ipinfo.io (supports IPINFO_TOKEN)
│   │   ├── ipwhois.rs             # ipwho.is
│   │   ├── ip2location.rs         # api.ip2location.io (supports IP2LOCATION_KEY)
│   │   ├── ipgeolocation.rs       # api.ipgeolocation.io v3 (auto-enabled by IPGEOLOCATION_KEY)
│   │   ├── ipapiis.rs             # api.ipapi.is (auto-enabled by IPAPIIS_KEY; explicit keyless)
│   │   └── extra.rs               # ipguide, iplocate, dbip, ipquery, ip9
│   ├── deep/
│   │   ├── mod.rs                 # Deep verification orchestrator + verdict synthesizer
│   │   ├── rdap.rs                # rdap.org lookup, parent traversal (rel="up"), org/dates
│   │   ├── geofeed.rs             # RFC 8805 geofeed URL extraction, CSV parsing, CIDR match
│   │   ├── bgp.rs                 # RIPEstat prefix-overview, looking-glass, routing-history
│   │   ├── communities.rs         # BGP community decoder (NTT AS2914, Cogent, Lumen, ISO-3166)
│   │   └── probe.rs               # Async rDNS (PTR) & TCP RTT probe (ports 443/80)
│   └── render/
│       ├── mod.rs                 # Output dispatcher (Default, Short, Json, IpOnly)
│       ├── human.rs               # Rich default terminal formatter (cards, tables, colors)
│       ├── short.rs               # Single-line --short formatter
│       └── json.rs                # Schema-v1 --json serializer
└── tests/
    ├── providers_mock.rs          # wiremock tests for every provider + error/timeout/429 cases
    ├── consensus_tests.rs         # unanimous, majority, conflict, tie-breaking, bogon tests
    ├── deep_mock.rs               # wiremock tests for RDAP, broken parent geofeed, BGP communities
    ├── cli_e2e.rs                 # assert_cmd tests for flags, --json, --short, exit codes
    └── fixtures/                  # Sanitized real JSON/CSV snapshots (e.g., 108.165.201.139)
```

---

## 3. Core Data Models (`src/model.rs`)

All output renderers consume the exact same serializable domain structures:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineKind {
    MaxmindHybrid,
    Maxmind,
    ProbeHybrid,
    WhoisGeofeed,
    IndependentDb,
    BgpHybrid,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RiskFlags {
    pub hosting: Option<bool>,
    pub proxy: Option<bool>,
    pub vpn: Option<bool>,
    pub mobile: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderResult {
    pub id: String,
    pub pipeline: PipelineKind,
    pub ok: bool,
    pub latency_ms: u64,
    pub country_code: Option<String>, // Uppercase ISO 3166-1 alpha-2
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub postal: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub isp: Option<String>,
    pub reverse_dns: Option<String>,
    pub flags: RiskFlags,
    pub error: Option<String>,
}
```

### Country / Coordinate Normalization Rules
- `country_code`: Always trim and uppercase (`"jp"` -> `"JP"`). Reject empty strings (`None`).
- `latitude` / `longitude`: Handle APIs that return floats (`35.6836`), numeric strings (`"35.6836"` — e.g. `geojs`), or combined `"lat,lon"` strings (`"40.2972,-111.6705"` — e.g. `ipinfo`).
- `asn`: Handle integers (`206264`), strings (`"206264"`), `"AS206264"`, or `"AS206264 Amarutu Technology Ltd"` via a shared `parse_asn(raw: &str) -> Option<u32>` helper.

---

## 4. Exit IP Discovery (`src/discovery.rs`)

### Forcing IPv4 vs IPv6
Create two dedicated `reqwest::Client` instances when not using a proxy:
- **IPv4 client**: `ClientBuilder::local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))` (`0.0.0.0`)
- **IPv6 client**: `ClientBuilder::local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED))` (`::`)

**Important proxy caveat**: When an HTTP/SOCKS proxy is active (`--proxy` or `HTTP_PROXY`/`ALL_PROXY`), binding to `0.0.0.0` or `::` only affects the local hop to the proxy (often `127.0.0.1`), **not** the proxy's outbound family. Therefore, use **dedicated IPv4-only and IPv6-only hostnames** so the proxy itself is forced to exit over IPv4 or IPv6!

### Verified Discovery Endpoints (Ordered Fallback Lists)

**IPv4 Discovery** (race or sequential fallback with 2000 ms timeout per endpoint):
1. `https://ipv4.icanhazip.com` (plain text IP)
2. `https://api.ipify.org` (plain text IP)
3. `https://api-ipv4.ip.sb/ip` (plain text IP)
4. `https://1.1.1.1/cdn-cgi/trace` (parse `ip=<addr>` line)

**IPv6 Discovery**:
1. `https://ipv6.icanhazip.com` (plain text IP)
2. `https://api6.ipify.org` (plain text IP)
3. `https://api-ipv6.ip.sb/ip` (plain text IP)

Validation: Always parse response with `str::trim().parse::<Ipv4Addr>()` or `Ipv6Addr` to reject HTML error/captive-portal pages.

---

## 5. Geolocation Providers (`src/providers/`)

### Provider Trait

```rust
#[async_trait] // or Pin<Box<dyn Future<...> + Send>> without extra crate
pub trait GeoProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn pipeline(&self) -> PipelineKind;
    fn is_default(&self) -> bool;
    async fn lookup(&self, client: &reqwest::Client, ip: IpAddr) -> ProviderResult;
}
```
Each provider struct stores `base_url: String` (defaulting to the production URL, overridable in tests for `wiremock`).

### Default 8 Keyless Providers (Balanced 4 vs 4 Across Pipelines)

| ID | Pipeline | Endpoint (Verified Live) | Notes & Field Mapping |
| :--- | :--- | :--- | :--- |
| `ip-api` | `MaxmindHybrid` | `http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query` | Free tier is **HTTP** (not HTTPS). Check `status == "success"`. Parse `as` (`"AS206264 ..."`) for ASN. Rich `proxy`/`hosting`/`mobile`/`reverse` flags. |
| `ipsb` | `Maxmind` | `https://api.ip.sb/geoip/{ip}` | HTTPS. Fields: `country_code`, `country`, `region`, `city`, `postal_code`, `latitude`, `longitude`, `timezone`, `asn` (int), `asn_organization`, `isp`, `organization`. |
| `geojs` | `Maxmind` | `https://get.geojs.io/v1/ip/geo/{ip}.json` | HTTPS. `latitude` and `longitude` are **strings**—parse to `f64`. `asn` is int; `organization_name` for org. |
| `ipguide` | `BgpHybrid` | `https://ip.guide/{ip}` | HTTPS. Nested `network.autonomous_system.{asn, organization}` and `location.{country, city, latitude, longitude, timezone}`. |
| `ipinfo` | `ProbeHybrid` | `https://ipinfo.io/{ip}/json` | HTTPS. Optional `Authorization: Bearer $IPINFO_TOKEN`. `country` is 2-letter ISO code (`"US"`). `loc` is `"lat,lon"` string. `org` is `"AS206264 Amarutu Technology Ltd"` (split ASN & org). `hostname` is rDNS. |
| `ipwhois` | `WhoisGeofeed` | `https://ipwho.is/{ip}` | HTTPS. Check `success == true`. Nested `connection.{asn, org, isp}` and `timezone.id`. |
| `ip2location` | `IndependentDb` | `https://api.ip2location.io/?ip={ip}` (+ `&key=$IP2LOCATION_KEY` if set) | HTTPS. Fields: `country_code`, `country_name`, `region_name`, `city_name`, `zip_code`, `latitude`, `longitude`, `asn` (string), `as`, `is_proxy`. |
| `iplocate` | `WhoisGeofeed` | `https://www.iplocate.io/api/lookup/{ip}` | HTTPS. Nested `asn.*`, `privacy.{is_hosting, is_proxy, is_vpn}`. |

### Auto-Enabled Keyed & Optional Extra Providers

| ID | Tier | Pipeline | Endpoint | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `ipgeolocation` | Auto-keyed | `IndependentDb` | `https://api.ipgeolocation.io/v3/ipgeo?apiKey=$IPGEOLOCATION_KEY&ip={ip}` | Auto-joins default runs when `IPGEOLOCATION_KEY` is set; dormant when unset. |
| `ipapiis` | Auto-keyed | `IndependentDb` | `https://api.ipapi.is/?q={ip}` (+ `&key=$IPAPIIS_KEY` if set) | Auto-joins default runs when `IPAPIIS_KEY` is set (full VPN/hosting/anycast data); explicit `-p ipapiis` / `all` also works keyless (30/day cap). |
| `dbip` | Extra | `WhoisGeofeed` | `https://api.db-ip.com/v2/free/{ip}` | `countryCode`, `countryName`, `stateProv`, `city`. |
| `ipquery` | Extra | `WhoisGeofeed` | `https://api.ipquery.io/{ip}` | Nested `isp.{asn, org, isp}`, `location.*`, `risk.{is_vpn, is_proxy, is_datacenter, is_mobile}`. |
| `ip9` | Extra | `ProbeHybrid` | `https://ip9.com.cn/get?ip={ip}` | CN domestic probe/DB (`ret == 200`); returns Chinese city/prov/ISP labels. |

**HTTP User-Agent**: Always send a clean User-Agent (`iploc/<version>`) and `Accept: application/json`. Never retry 429s in a tight loop; fail fast and record `"rate limited (HTTP 429)"`.

---

## 6. Deep Verification Engine (`src/deep/`)

All `--deep` sub-tasks run **concurrently** (`tokio::join!`) with a default 5000 ms timeout per request:

### 6.1 RDAP Ownership (`src/deep/rdap.rs`)
1. `GET https://rdap.org/ip/{ip}` (follows 302 redirect to authoritative RIR: ARIN, RIPE, APNIC, LACNIC, AFRINIC).
2. Extract:
   - `cidr` (from `cidr0_cidrs` or `startAddress`–`endAddress`)
   - `handle`, `name`, `type` (`ALLOCATION`, `REALLOCATED`, etc.)
   - `registrant` org name & country (from `entities` where `roles` contains `"registrant"`, parsing `vcardArray` `fn` and `adr`)
   - `last_changed` / `registration` event dates
   - Direct geofeed URL: check `links` where `rel == "geofeed"`, or regex `(?i)geofeed[:\s]+(https?://\S+)` in `remarks[].description[]`.
3. **Parent lookup (1 hop)**: If `links` has an entry with `rel == "up"`, fetch it to extract parent `cidr`, parent registrant org, and any **inherited geofeed URL**.

### 6.2 RFC 8805 Geofeed Verification (`src/deep/geofeed.rs`)
1. If a direct or inherited geofeed URL was found in RDAP:
   - Validate scheme is `http` or `https` and cap download size (e.g., max **2 MiB**) to prevent abuse/memory blowup.
   - Parse CSV lines per RFC 8805 (`ip_prefix,alpha2code,region,city,postal_code`), ignoring `#` comments and trimming stray whitespace/tabs around fields (real-world bug observed in `acedatacenter.com/geofeed.csv`: `108.165.201.0/24\t,US,US-UT,Orem,84097`).
   - Find the **longest-prefix-match** (`IpNet::contains(&ip)` with maximum `prefix_len()`) covering the target IP.
   - Record whether the geofeed is `direct` or `inherited` from a parent CIDR.

### 6.3 BGP Routing & Communities (`src/deep/bgp.rs` & `communities.rs`)
Query RIPEstat public JSON APIs concurrently:
1. **Prefix Overview**: `https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}`
   - Extracts announced `prefix` (e.g., `108.165.201.0/24`) and current `asns` (`[{asn, holder}]`).
2. **Looking Glass**: `https://stat.ripe.net/data/looking-glass/data.json?resource={prefix}`
   - Scans BGP `community` strings across RRCs to decode known geographic ingress communities:
     - **NTT (`AS2914`)**: `2914:1xxx` city/PoP table (e.g. Tokyo `1408`, Osaka `1403`, Singapore `1405`, Hong Kong `1409`, Frankfurt/Dusseldorf `1201`, Amsterdam `1206`, London `1203`, Paris `1205`, Ashburn `1001`, San Jose/SF `1008`, Los Angeles `1005`, New York `1009`, Seattle `1007`, Dallas `1004`, etc.) and `2914:2xxx`/`3xxx` country/regional tags (only evaluated when `2914` is directly adjacent to the origin ASN).
     - **Standard ISO-3166 numeric country communities** (`65102:<iso3>`, e.g., `65102:392` -> `392` = Japan, `840` = US, `702` = SG, `276` = DE, `826` = GB, etc.).
     - **Cogent (`AS174`)** country (`174:22009..22014`) & regional (`174:21001..21401`) tags when `174` is adjacent to the origin ASN.
   - Never guess unknown communities—only emit decoded signals backed by the curated lookup table, along with the raw community token for auditability.
3. **Routing History** (lightweight summary): `https://stat.ripe.net/data/routing-history/data.json?resource={prefix}&starttime=<12_months_ago>`
   - Counts distinct origin ASNs in the past 12 months (`asn_churn_12m`). If `>= 2`, flags active IP leasing/reassignment.

### 6.4 Local Network Signals (`src/deep/probe.rs`)
1. **Reverse DNS (PTR)**: Async lookup via `hickory-resolver` (`TokioResolver::builder_tokio()`) with 2000 ms timeout.
2. **Local TCP RTT**: Attempt non-privileged TCP connect (`tokio::net::TcpStream::connect`) to port `443` (fallback `80`) with 2000 ms timeout; measure elapsed milliseconds. (TCP connect works on Linux, macOS, and Windows without root/CAP_NET_RAW privileges, unlike raw ICMP sockets.) If both ports refuse/timeout, report `unreachable (ports 443/80 closed)`.

### 6.5 Verdict Synthesizer (`src/deep/mod.rs`)
Deterministic, explainable rules (no black-box ML):
1. Collect geographic country/city hints from decoded **BGP ingress communities**.
2. If BGP looking glass shows **3 or more distinct countries simultaneously**, classify as an **Anycast network** (`confidence: medium`, `country_code: null`) rather than picking a single fixed host city.
3. Else if BGP communities provide a consistent country `C_bgp`:
   - Set verdict country = `C_bgp` (and city if a PoP community like `2914:1408` specifies one), confidence = `high`.
   - If RFC 8805 geofeed reports `C_geo != C_bgp`, flag `geofeed_mismatch = true` and generate explanation noting whether the geofeed is `inherited` from a parent block.
4. Else if providers have a clear `unanimous`/`majority` country matching direct geofeed, confirm with `high`/`medium` confidence.
5. Else report `inconclusive` with all gathered evidence (RDAP, geofeed, BGP origin ASN, churn, RTT) so the user can decide.

---

## 7. Security, Privacy & Reliability Guardrails

- **No untrusted redirects / SSRF concerns**: Geofeed URLs fetched in `--deep` mode must only use `http://` or `https://`, must have a strict 2 MiB body cap, and 5 s timeout.
- **No secrets in code or output**: Read optional keys (`IPINFO_TOKEN`, `IP2LOCATION_KEY`) exclusively from environment variables; never print them in debug logs, errors, or `--json` output.
- **Private/Bogon guard (`src/classify.rs`)**: Detect non-global IPs before any network call:
  - IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`.
  - IPv6: `::`, `::1`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast), `2001:db8::/32` (documentation).
- **Concurrency bounds**: Use a semaphore (e.g., max 4 concurrent target IPs in batch mode) so multi-IP runs stay fast without triggering 429s.

---

## 8. Testing & CI Strategy

1. **Unit tests**:
   - `classify.rs`: private/public/CGNAT/ULA/link-local IPv4 & IPv6 coverage.
   - `consensus.rs`: unanimous, majority, 3-vs-3 split, single provider, tie-breakers, coordinate median, ASN parsing.
   - `geofeed.rs`: RFC 8805 parsing, comments, stray tabs/spaces (regression test for `108.165.201.0/24\t,US,US-UT,Orem,84097`), longest-prefix match.
   - `communities.rs`: NTT `2914:1408` -> Tokyo JP, `65102:392` -> Japan JP, unknown tokens ignored cleanly.
   - `render/*.rs`: snapshot/assertion tests for default, `--short`, `--json` (verify `serde_json::from_str` succeeds and has zero ANSI codes).
2. **Offline Mock Integration Tests (`wiremock`)**:
   - Every provider tested against real sanitized JSON fixtures (`tests/fixtures/`), plus malformed JSON, HTTP 429, HTTP 500, and timeout tests.
   - Full `--deep` pipeline tested against sanitized `108.165.201.139` fixtures verifying the exact verdict: `Tokyo, JP` via NTT `2914:1408` + broken inherited parent geofeed detection.
3. **Optional Live Smoke Test (`#[ignore]`)**:
   - Tagged `#[ignore]` so `cargo test` always passes offline/deterministically; runnable via `cargo test -- --ignored`.
4. **GitHub Actions (`.github/workflows/ci.yml`)**:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test`
   - Release build matrix on `ubuntu-latest`, `macos-latest`, `windows-latest`.
