# `AGENT.md` — Engineering Rules & Instructions for Code Subagents

This repository implements **`iploc`**, a cross-platform native Rust CLI for discovering real exit IPv4/IPv6 addresses, comparing multiple geolocation providers, and verifying physical hosting location via RDAP, RFC 8805 geofeeds, and BGP routing signals.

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
   - Zero `.unwrap()` or `.expect()` in production library/CLI paths (`src/`). Use `?`, `Option`, `Result`, and `thiserror`/`anyhow`. (Tests may use `.unwrap()`.)
   - External APIs return weird JSON, HTML error pages, HTTP 429s, empty strings, or hang forever. Every HTTP call MUST enforce a timeout and gracefully return a structured error (`ProviderResult { ok: false, error: Some(...), .. }`) without aborting other providers.
   - Cap geofeed downloads at **2 MiB** and validate URL schemes (`http`/`https` only).
4. **Never leak secrets**:
   - Optional tokens (`IPINFO_TOKEN`, `IP2LOCATION_KEY`) are read from environment variables only and MUST never be logged, printed in errors, or serialized into `--json`.

---

## 2. Recommended Implementation Order (for Subagents)

When dividing work or building incrementally, follow this clean dependency order so every milestone compiles and passes tests:

1. **Milestone 1 — Core Skeleton & Data Models**:
   - `Cargo.toml`, `src/cli.rs`, `src/model.rs`, `src/classify.rs`, `src/http.rs`.
   - Unit tests for CLI flag validation (mutual exclusions, targets) and private/bogon IP classification.
2. **Milestone 2 — Discovery & Providers**:
   - `src/discovery.rs` (IPv4 & IPv6 exit IP discovery with fallback endpoints and proxy awareness).
   - `src/providers/*` (`GeoProvider` trait, all 6 default providers + 4 extra providers, concurrent runner).
   - `tests/fixtures/` + `tests/providers_mock.rs` using `wiremock` (covering valid payloads, string coords, `"lat,lon"`, HTTP 429, malformed JSON, timeouts).
3. **Milestone 3 — Consensus Engine & Output Renderers**:
   - `src/consensus.rs` + unit tests (`tests/consensus_tests.rs`).
   - `src/render/{mod,human,short,json}.rs` — polish visual alignment, colors, conflict banners, and `NO_COLOR`/non-TTY behavior.
   - Wire up `src/lib.rs` and `src/main.rs` so `iploc`, `iploc <ip>`, `iploc --short`, `iploc --json`, and `iploc --ip-only` all work end-to-end.
4. **Milestone 4 — Deep Verification (`--deep`)**:
   - `src/deep/{rdap,geofeed,bgp,communities,probe,mod}.rs`.
   - `tests/deep_mock.rs` with real sanitized fixtures for `108.165.201.139` verifying parent geofeed inheritance, stray-tab CSV tolerance, NTT `2914:1408` community decoding, and final verdict synthesis.
   - Integrate Deep Verification panel into `render/human.rs`, `render/short.rs`, and `render/json.rs`.
5. **Milestone 5 — Polish, E2E Tests & CI**:
   - `tests/cli_e2e.rs` (`assert_cmd`), optional `#[ignore]` live smoke test, and `.github/workflows/ci.yml`.
   - Verify real CLI output visually on both a unanimous IP (e.g., `1.1.1.1`) and a conflicting IP (`108.165.201.139`) with default, `--short`, `--json`, and `--deep`.

---

## 3. Coding Style & Quality Standards

- **Rust idioms**:
  - Prefer clear, small functions and explicit types over clever macros.
  - Normalize country codes (`to_ascii_uppercase()`), trim whitespace from all external strings, and treat empty strings `""` as `None`.
  - Keep `GeoProvider` implementations concise—each provider file should be ~60–100 lines with its own deserialization struct and clean mapping into `ProviderResult`.
- **Error messages**:
  - User-facing errors should be actionable and concise (e.g., `"Invalid IP or hostname 'foo..bar'"` or `"All 6 providers timed out (timeout: 3000ms) — try increasing --timeout"`).
- **Comments**:
  - Add brief comments only for non-obvious invariants (e.g., why IPv4/IPv6 discovery uses family-specific hostnames under proxies, or why RFC 8805 CSV fields are trimmed for stray tabs).

---

## 4. Required Verification Checklist

Every code subagent **MUST** run and pass all of the following before reporting completion:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

When verifying UX changes (Milestone 3+):
- Run the compiled binary against a live unanimous IP (`cargo run -- 1.1.1.1`), a live conflicting IP (`cargo run -- 108.165.201.139`), and `--deep` (`cargo run -- --deep 108.165.201.139`) to visually inspect alignment, spacing, and readability.
- Pipe `cargo run -- --json 108.165.201.139 | jq .` to confirm `stdout` is 100% pure valid JSON with zero stray output or ANSI escape sequences.
- Run `NO_COLOR=1 cargo run -- 108.165.201.139` and verify zero ANSI escape codes appear.

---

## 5. Out-of-Scope / Do Not Do

- Do **not** build a GUI or web server; `iploc` is strictly a native CLI tool.
- Do **not** embed a multi-megabyte GeoLite2 `.mmdb` database file inside the repo/binary (keep the binary small and live-queried).
- Do **not** rely on raw ICMP sockets requiring root/sudo privileges for RTT probing; use non-privileged TCP connect timing.
- Do **not** make live internet calls inside default `cargo test` runs—mock all HTTP responses with `wiremock`, and mark any live network smoke tests with `#[ignore]`.
