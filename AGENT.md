# `AGENT.md` — Engineering Rules & Instructions for Code Subagents

This repository implements **`iploc`**, a cross-platform native Rust CLI for discovering real exit IPv4/IPv6 addresses, comparing multiple geolocation providers, and adjudicating physical hosting location via spatial clustering, speed-of-light latency probing (Globalping, Check-Host.cc, RIPE IPmap), and BGP routing signals.

**Before writing any code**, read [`DESIGN.md`](./DESIGN.md) and [`TECH.md`](./TECH.md) in full. Treat them as the authoritative specification.

---

## 1. Ground Rules

1. **Follow the architecture in `TECH.md`**:
   - Keep `src/main.rs` thin (CLI parsing, spinner, exit codes) and put all core logic in `src/lib.rs` and submodules.
   - Do **not** add OpenSSL / `native-tls` dependencies. Always use `reqwest` with `default-features = false` and `rustls` so cross-platform builds stay self-contained.
   - Do **not** add heavy or unnecessary crates beyond those specified in `TECH.md` without a compelling reason.
2. **Protect user experience & Unix contracts**:
   - `stdout` is strictly for command output. All spinners, progress messages, and diagnostic warnings MUST go to `stderr` (and spinners MUST be disabled when `!stderr.is_terminal()`, or when `--json`, `--short`, or `--ip-only` is active).
   - `--json` MUST emit strictly valid, ANSI-free JSON matching `schema_version: 1` in `DESIGN.md`.
   - `--short` MUST emit one concise, cleanly parseable plain-text line per IP (no headers, no spinners, and no ANSI codes when stdout is not a TTY or `NO_COLOR`/`--no-color` is set).
   - Honor `NO_COLOR` env var, `--no-color`, and `!stdout.is_terminal()`.
3. **Never panic on untrusted network data**:
   - Zero `.unwrap()` or `.expect()` in production library/CLI paths (`src/`). Use `?`, `Option`, `Result`, and `thiserror`. (Tests may use `.unwrap()`.)
   - External APIs return weird JSON, HTML error pages, HTTP 429s, empty strings, or hang forever. Every HTTP call MUST enforce a timeout and gracefully return a structured error without aborting other providers.
   - Keep external probe/API calls 100% keyless (`api.globalping.io`, `api.check-host.cc`, `ipmap-api.ripe.net`, `stat.ripe.net`). Never use `traceroute` or `mtr` in active probing.
4. **Never leak secrets**:
   - Optional tokens (`IPINFO_TOKEN`, `IP2LOCATION_KEY`, `IPGEOLOCATION_KEY`, `IPAPIIS_KEY`) are read from environment variables only and MUST never be logged, printed in errors, or serialized into `--json`.

---

## 2. Core Subsystems

1. **Core Skeleton & Spatial Clustering (`src/geo.rs`, `src/consensus.rs`)**:
   - Haversine great-circle distance, synthetic country-centroid filtering, 150 km metro clustering, `RegionalConflict` detection, and cross-border metro guard (`< 150 km`).
2. **Discovery & Providers (`src/discovery.rs`, `src/providers/*`)**:
   - IPv4 & IPv6 exit IP discovery with fallback endpoints and proxy awareness.
   - Concurrent GeoIP lookups across 8 keyless default providers + keyed/extra providers (`tests/providers_mock.rs`).
3. **Active Latency & BGP Adjudication (`src/deep/*`)**:
   - `src/deep/globalping.rs`: Keyless Globalping `ICMP` -> `TCP:443` -> `TCP:80` probing (2 probes/candidate, cached `/v1/probes`, 422 relaxation, 429 handling).
   - `src/deep/checkhost.rs`: Keyless Check-Host.cc (`api.check-host.cc`) worldwide `POST /ping` / `POST /tcp` fallback and single-request third-location locator (with Tor node filtering and city-coordinate verification).
   - `src/deep/ipmap.rs`: Keyless RIPE IPmap passive latency cache & Anycast detection.
   - `src/deep/bgp.rs` & `communities.rs`: RIPEstat prefix overview, looking-glass geo communities, and 12-month ASN churn.
   - `src/deep/probe.rs`: Unprivileged local TCP connect + RST RTT on `[443, 80, 22, 53]` and conservative PTR geo-hint parsing.
   - `src/deep/adjudicate.rs`: Physics-based speed-of-light refutation, Anycast detection, and third-location anomaly pinpointing / warnings.
4. **Renderers & CLI (`src/cli.rs`, `src/render/*`)**:
   - Auto-triggers verification when cluster spread `>= 300 km` (opt out via `--no-verify`, force via `--deep`).

---

## 3. Coding Style & Quality Standards

- **Rust idioms**:
  - Prefer clear, small functions and explicit types over clever macros.
  - Normalize country codes (`to_ascii_uppercase()`), trim whitespace from all external strings, and treat empty strings `""` as `None`.
  - Keep `GeoProvider` implementations concise—each provider file should be ~60–100 lines with its own deserialization struct and clean mapping into `ProviderResult`.
- **Error messages**:
  - User-facing errors should be actionable and concise (e.g., `"Invalid IP or hostname 'foo..bar'"` or `"Globalping rate limit reached (250 free tests/hour)"`).
- **Comments**:
  - Add brief comments only for non-obvious invariants (e.g., why IPv4/IPv6 discovery uses family-specific hostnames under proxies, or why Globalping `state` is US-only).

---

## 4. Required Verification Checklist

Every code subagent **MUST** run and pass all of the following before reporting completion:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

When verifying UX changes:
- Run the compiled binary against a unanimous IP (`cargo run -- 1.1.1.1`), a conflicting IP (`cargo run -- 108.165.201.139`), `--no-verify`, `--deep`, and a regional split IP (`cargo run -- 110.242.68.66`) to inspect alignment, spacing, and readability.
- Pipe `cargo run -- --json 108.165.201.139 | jq .` to confirm `stdout` is 100% pure valid JSON with zero stray output or ANSI escape sequences.
- Run `NO_COLOR=1 cargo run -- 108.165.201.139` and verify zero ANSI escape codes appear.

---

## 5. Out-of-Scope / Do Not Do

- Do **not** build a GUI or web server; `iploc` is strictly a native CLI tool.
- Do **not** embed a multi-megabyte GeoLite2 `.mmdb` database file inside the repo/binary (keep the binary small and live-queried).
- Do **not** rely on raw ICMP sockets requiring root/sudo privileges for RTT probing; use non-privileged TCP connect timing.
- Do **not** make live internet calls inside default `cargo test` runs—mock all HTTP responses with `wiremock`, and mark any live network smoke tests with `#[ignore]`.
