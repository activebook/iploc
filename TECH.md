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
| `hickory-resolver` | Async cross-platform PTR (rDNS) and A/AAAA resolution |
| `owo-colors` | `supports-colors` — zero-alloc ANSI colors honoring `NO_COLOR` & TTY |
| `indicatif` | Clean stderr spinner in interactive TTY default mode only |
| `chrono` | `clock`, `serde` — ISO-8601 UTC timestamp for `--json` (`generated_at`) |
| `is-terminal` (or `std::io::IsTerminal`) | Use `std::io::IsTerminal` (stable in Rust std!) — no extra crate needed |

**Dev-dependencies**:
- `wiremock` — deterministic offline HTTP mock tests for every provider, discovery endpoint, Globalping, RIPE IPmap, and RIPEstat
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
│   ├── geo.rs                     # Haversine distance, centroid filtering, 150 km metro clustering
│   ├── http.rs                    # reqwest Client builder (IPv4/IPv6 bind, proxy, timeout, UA)
│   ├── discovery.rs               # Public exit IPv4 & IPv6 discovery with fallback endpoints
│   ├── consensus.rs               # Voting, spatial split detection, auto-verify triggers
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
│   │   ├── mod.rs                 # Verification orchestrator (auto-trigger & --deep)
│   │   ├── adjudicate.rs          # Physics-based speed-of-light, Anycast & fallback verdict engine
│   │   ├── globalping.rs          # Keyless Globalping ICMP -> TCP:443 -> TCP:80 active probing
│   │   ├── ipmap.rs               # Keyless RIPE IPmap passive latency cache & Anycast lookup
│   │   ├── bgp.rs                 # RIPEstat prefix-overview, looking-glass, routing-history
│   │   ├── communities.rs         # BGP community decoder (NTT AS2914, Cogent, ISO-3166)
│   │   └── probe.rs               # Async rDNS PTR hints & TCP connect + RST RTT ([443,80,22,53])
│   └── render/
│       ├── mod.rs                 # Output dispatcher (Default, Short, Json, IpOnly)
│       ├── human.rs               # Rich default terminal formatter (cards, tables, colors)
│       ├── short.rs               # Single-line --short formatter
│       └── json.rs                # Schema-v1 --json serializer
└── tests/
    ├── providers_mock.rs          # wiremock tests for every provider + error/timeout/429 cases
    ├── consensus_tests.rs         # unanimous, majority, conflict, regional split, metro merge
    ├── deep_mock.rs               # wiremock tests for Globalping fallback, IPmap, BGP & adjudicator
    └── cli_e2e.rs                 # assert_cmd tests for flags, --json, --short, exit codes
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

## 6. Verification & Active Adjudication Engine (`src/deep/`)

Triggered automatically when GeoIP clusters disagree by `>= 300 km` (or `cross_border_metro`), or forced via `--deep` (and opted out via `--no-verify`).

### 6.1 Keyless Globalping Active Probing (`src/deep/globalping.rs`)
1. Cache `GET https://api.globalping.io/v1/probes` locally (1-hour TTL, gzipped, no API key).
2. Select **2 probes per candidate cluster** (up to 3 clusters separated by `>= 150 km`), favoring probes matching the target ASN within `250 km` and otherwise maximizing ASN diversity. Only attach `"state"` for US (`country == "US"`).
3. Run fast ping ladder (**no traceroute/MTR**, `packets: 2` per stage, reusing measurement IDs across fallbacks):
   - Stage 1: `ICMP`
   - Stage 2: `TCP:443` (or `TCP:80` first if local probe showed `80` open and `443` closed)
   - Stage 3: `TCP:80` (or `TCP:443`)
4. Handle HTTP `422` by relaxing `asn` -> `city` once; fail gracefully on HTTP `429` (`250 free tests/hour`).

### 6.2 Keyless Check-Host.cc Worldwide Fallback & Third-Location Locator (`src/deep/checkhost.rs`)
Used as a **1-request-credit** worldwide safety net (`https://api.check-host.cc`, no API key required):
1. **Fallback trigger**: Runs `ICMP` -> `TCP:443` -> `TCP:80` (omitting `region` so `api.check-host.cc` fans out across all ~59 active nodes for 1 credit) if Globalping fails/rate-limits or drops probes when local TCP saw port 443/80 open.
2. **Third-location locator trigger**: When Globalping succeeds on protocol `P` yet detects a third-location anomaly, runs one worldwide Check-Host.cc sweep on `P` and merges results (`source: "globalping+check-host.cc"`).
3. **Node sanitization**: Filters out Tor exit nodes (`countryCode == "T1"` / `continent == "AN"`), fills `null` coordinates and overrides corrupted coordinates via a curated city-coordinate table + country centroid sanity checks, and clamps integer `0 ms` replies to `0.5 ms`.

### 6.3 RIPE IPmap Passive Cache (`src/deep/ipmap.rs`)
- `GET https://ipmap-api.ripe.net/v1/locate/{ip}/best?client=iploc` (2500 ms timeout).
- Extracts cached RIPE Atlas `minRtt`, speed-of-light radius, and `anycast` / `numClusters`. If `anycast == true` and `num_clusters >= 3`, short-circuits Globalping immediately.

### 6.4 BGP Routing & Communities (`src/deep/bgp.rs` & `communities.rs`)
Query RIPEstat public JSON APIs concurrently:
1. **Prefix Overview**: `https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}`
2. **Looking Glass**: `https://stat.ripe.net/data/looking-glass/data.json?resource={prefix}` (NTT `AS2914`, Cogent `AS174`, ISO-3166 `65102:*`).
3. **Routing History**: `https://stat.ripe.net/data/routing-history/data.json?resource={prefix}&starttime=<12_months_ago>`

### 6.5 Local Network Signals (`src/deep/probe.rs`)
1. **Reverse DNS (PTR)** + conservative PTR geo-hint extraction (cloud regions, backbone tags/IATAs, Chinese provincial reverse zones).
2. **Local TCP Connect + RST RTT**: Probes `[443, 80, 22, 53]` concurrently without root privileges, recording both `SYN-ACK` (`Open`) and genuine remote `ConnectionRefused` (`Reset` when unproxied and `>= 1 ms`).

### 6.6 Physics-Based Adjudicator (`src/deep/adjudicate.rs`)
1. **Anycast Detection First**: Active probe disjoint speed-of-light disks (`> 1000 km`, requiring `>= 2` disjoint pairs on worldwide sweeps), RIPE IPmap `anycast`, or BGP communities in `>= 3` countries.
2. **Speed-of-Light Elimination**: Refute any cluster `C` where `haversine(probe, C) > 102.1 * rtt + 150 km`. Score survivors by nearest effective RTT (`r - d / 68.0`) and global L1 residual.
3. **Third-Location Locator / Warning**: When all candidates are refuted or local RTT is elevated (`> 40 ms` hosting / `> 55 ms` general), Check-Host.cc worldwide probes pinpoint the actual region if an uncontradicted probe lies within `25 ms` (`method: "active_<proto>_global"`); otherwise downgrade confidence and warn.
4. **Passive Fallback**: Cross-border metro (`< 150 km`) -> BGP communities (guarded against foreign transit peering overriding `RegionalConflict` or stable single-country consensus) -> RIPE IPmap cached RTT -> uncontested consensus -> inconclusive.

---

## 7. Security, Privacy & Reliability Guardrails

- **No secrets in code or output**: Read optional GeoIP keys (`IPINFO_TOKEN`, `IP2LOCATION_KEY`, `IPGEOLOCATION_KEY`, `IPAPIIS_KEY`) exclusively from environment variables; never print them in debug logs, errors, or `--json` output. Active probing (`Globalping`, `Check-Host.cc`, `RIPE IPmap`, `RIPEstat`) is 100% keyless.
- **Private/Bogon guard (`src/classify.rs`)**: Detect non-global IPs before any network call.
- **Concurrency bounds**: Use a semaphore (max 4 concurrent target IPs in batch mode).

---

## 8. Testing & CI Strategy

1. **Unit tests**:
   - `geo.rs`: Haversine accuracy & antipodes, placeholder centroid filtering, metro clustering.
   - `classify.rs`: private/public/CGNAT/ULA/link-local IPv4 & IPv6 coverage.
   - `ipmap.rs`, `globalping.rs`, & `checkhost.rs`: IPmap JSON parsing, probe selection, US-only `state`, Tor filtering, null/corrupt coordinate repair.
   - `communities.rs` & `probe.rs`: NTT/Cogent/ISO communities, PTR geo hints.
   - `render/*.rs`: CJK column width alignment & ANSI-free JSON validation.
2. **Offline Mock Integration Tests (`wiremock`)**:
   - `tests/providers_mock.rs`: every provider + malformed JSON, HTTP 429, HTTP 500, timeouts.
   - `tests/consensus_tests.rs`: unanimous, majority, conflict, `RegionalConflict`, cross-border metro, borderline spread.
   - `tests/deep_mock.rs`: Globalping `ICMP -> TCP:443 -> TCP:80` fallback, `422` relaxation, `429` -> Check-Host.cc worldwide fallback, third-location locator sweep, RIPE IPmap Anycast short-circuit, disjoint SOL Anycast, third-location warnings.
3. **Optional Live Smoke Test (`#[ignore]`)**:
   - Tagged `#[ignore]` so `cargo test` always passes offline/deterministically; runnable via `cargo test -- --ignored`.
4. **GitHub Actions (`.github/workflows/ci.yml`)**:
   - `cargo fmt --all -- --check`
   - `cargo clippy --all-targets --all-features -- -D warnings`
   - `cargo test`
   - Release build matrix on `ubuntu-latest`, `macos-latest`, `windows-latest`.
