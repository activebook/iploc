# `iploc` Geolocation & Adjudication Algorithm

This document specifies the complete spatial clustering, consensus detection, active probing, and physics-based geolocation adjudication algorithms implemented in `iploc`.

---

## 1. End-to-End Pipeline

```mermaid
flowchart TD
    A["8+ GeoIP Providers"] --> B["Spatial Clustering (src/geo.rs): Haversine + 150 km metro merge + centroid filter"]
    B --> C["Consensus Classification (src/consensus.rs)"]
    C --> D{"max_distance_km >= 300 km or --deep?"}
    D -- "No (or --no-verify)" --> E["Report GeoIP Consensus"]
    D -- "Yes" --> F["Parallel Passive & Local Signals (tokio::join!)"]
    F --> F1["RIPE IPmap Best-Match + Anycast (2.5s)"]
    F --> F2["RIPEstat BGP + Communities + 12m Churn"]
    F --> F3["Local PTR Geo Hint + TCP 443/80/22/53 RTT"]
    F1 --> G{"IPmap Anycast with >= 3 clusters?"}
    G -- "Yes" --> H["Immediate Verdict: Anycast (0 active probes)"]
    G -- "No" --> I{"Cross-border metro < 150 km?"}
    I -- "Yes" --> M["BGP -> IPmap -> Inconclusive"]
    I -- "No" --> J["Globalping Keyless Ladder: ICMP -> TCP:443 -> TCP:80"]
    J --> K{"Globalping failed, or dropped open TCP?"}
    K -- "Yes" --> L["Fallback: Check-Host.cc Worldwide Sweep (1 credit)"]
    K -- "No" --> N["Initial Adjudication (src/deep/adjudicate.rs)"]
    L --> N
    N --> O{"Third-location anomaly on Globalping?"}
    O -- "Yes" --> P["1 Check-Host.cc Worldwide Sweep -> Re-adjudicate"]
    O -- "No" --> Q["Final Verdict"]
    P --> Q
```

---

## 2. Stage 1 — Great-Circle Distance & Spatial Clustering (`src/geo.rs`)

Because leased or reallocated IP blocks cause GeoIP pipelines to disagree across continents or across domestic states/provinces, `iploc` never averages distant points or picks an arbitrary midpoint. Instead, it clusters provider coordinates geometrically.

### 2.1 Great-Circle Distance (Haversine)

Using WGS-84 mean Earth radius $R = 6371.0088\text{ km}$ (`EARTH_RADIUS_KM`), distance $d$ between $(\phi_1, \lambda_1)$ and $(\phi_2, \lambda_2)$ in radians is computed via `haversine_km`:

$$a = \sin^2\!\left(\frac{\phi_2 - \phi_1}{2}\right) + \cos\phi_1 \cos\phi_2 \sin^2\!\left(\frac{\lambda_2 - \lambda_1}{2}\right)$$

$$d = 2 R \operatorname{atan2}\!\left(\sqrt{a},\, \sqrt{1 - a}\right)$$

### 2.2 Placeholder & Synthetic Centroid Filtering (`is_placeholder_centroid`)

Free GeoIP APIs frequently attach a country's geographic center to a real city name when they lack sub-country resolution (for instance, returning `"Chengde"` paired with China's database centroid `(34.7725, 113.7266)` near Zhengzhou). Treating that centroid as Chengde's location would create false clusters or pull city coordinates by 700+ km.

A provider coordinate pair `(lat, lon)` is rejected into the **deferred** pool if any of the following holds:
1. Non-finite or out of range (`|lat| > 90` or `|lon| > 180`).
2. Null Island (`|lat| < 0.01 && |lon| < 0.01`).
3. Both `city` and `region` are `None` (country-level precision only).
4. Within **20 km** of a known synthetic country centroid in `KNOWN_CENTROIDS` (e.g., CN `(34.7725, 113.7266)` and `(35.8617, 104.1954)`, US `(37.7510, -97.8220)` and `(39.8283, -98.5795)`, AU, BR, IN, DE, CA, RU), **unless** the provider's city matches that centroid's real host city allowlist (e.g., Zhengzhou, Wichita, Kassel).

### 2.3 Two-Pass Metro Clustering (`cluster_providers`)

Providers are sorted deterministically by consensus rank (`provider_rank`), then clustered in two passes (`METRO_MERGE_RADIUS_KM = 150.0 km`):

1. **Pass 1 (Real-Coordinate Providers):**
   - For each provider with non-placeholder coordinates, search existing clusters in the **same** `country_code` whose median center `(median(lat), median(lon))` is within `150.0 km`.
   - Attach to the nearest matching cluster (appending its coordinates to the cluster's `usable_coords`), or start a new cluster.
   - Clusters never merge across international borders (`country_code` must match), preserving cross-border metros (e.g., Hong Kong vs Shenzhen) as distinct country camps.
2. **Pass 2 (Deferred Providers):**
   - Attach deferred providers whose `city` matches an existing cluster's member city (case-insensitive) in the same country — **increasing that cluster's vote count without contaminating its `(lat, lon)`**.
   - If an entire country has **zero** usable city-level clusters (e.g., only `dbip` voted for that country without coordinates), synthesize a fallback cluster using `country_approx_coords(cc)` (`approx_coords = true`) so that country can still be probed or counted in distance spread.

### 2.4 Cluster Ranking & Distance Spread

Clusters are sorted descending by:
1. Vote `count`
2. `pipeline_diversity` (distinct `PipelineKind`s represented: MaxMind, BGP/Hybrid, Probe/Hybrid, WHOIS/Geofeed, Independent DB)
3. Best (lowest) `provider_rank`
4. Lexicographic `country_code`, then `city`

`max_distance_km` is the maximum Haversine distance across all pairs of finalized clusters (`0.0` when fewer than 2 clusters exist).

---

## 3. Stage 2 — Consensus Classification & Trigger Rules (`src/consensus.rs`)

### 3.1 Status Classification

Given `responded` valid GeoIP responses, sorted `country_votes`, and spatial `clusters`:

| Status | Exact Condition |
| :--- | :--- |
| `NoData` | `responded == 0` |
| `Conflict` | `>= 2` countries voted **and** strict majority rule fails |
| `Majority` (cross-country) | `>= 2` countries voted **and** `top * 2 > responded` **and** `top - second >= 2` |
| `Single` | Only 1 country and `responded == 1` |
| `Majority` (intra-country) | 1 country, `clusters.len() >= 2`, `max_distance_km >= 300 km`, **and** `top_c.count * 2 > total_clustered` **and** `top_c.count - second_c.count >= 2` |
| `RegionalConflict` | 1 country, `clusters.len() >= 2`, `max_distance_km >= 300 km`, and no strict cluster majority (e.g., 3 Baoding vs 2 Chengde vs 1 Shanghai) |
| `Unanimous` | Single country and either `< 2` clusters or `max_distance_km < 300 km` |

### 3.2 Cross-Border Metro & Auto-Verify Triggers

- `cross_border_metro`: `true` when `country_votes.len() >= 2 && clusters.len() >= 2 && max_distance_km < 150.0 km`. At `< 150 km`, fiber delay difference is `< 1.5 ms` — below Internet jitter — so latency probing is skipped.
- `should_auto_verify(consensus)`: triggers verification automatically (unless `--no-verify` is passed) when `clusters.len() >= 2 && max_distance_km >= 300.0 km` **and**:
  - `status` is `Conflict` or `RegionalConflict`, **or**
  - `status` is `Majority` with at least one secondary cluster having `count >= 2` and distance `>= 300.0 km` from the winning cluster.
- When `--deep` (`-d`) is passed:
  - Runs RIPE IPmap + BGP + Local Network Signals even if GeoIP providers unanimously agree.
  - Runs active Globalping / Check-Host.cc probing when `should_deep_probe_globalping(consensus)` holds (`clusters.len() >= 2 && max_distance_km >= 150.0 && !cross_border_metro`).

---

## 4. Stage 3 — Parallel Passive & Local Signals (`tokio::join!`)

When verification runs, three independent probes execute concurrently in [`run_deep_verification`](file:///home/antigravity/activebook/iploc/src/deep/mod.rs):

### 4.1 RIPE IPmap Passive Cache (`src/deep/ipmap.rs`)
- Queries `GET https://ipmap-api.ripe.net/v1/locate/{ip}/best?client=iploc` (`2500 ms` timeout, keyless).
- Parses cached RIPE Atlas `minRtt`, speed-of-light radius `maxDistanceMetres`, and contribution engine metadata `anycast` + `numClusters`.
- **Short-circuit rule:** If `anycast == Some(true) && num_clusters >= 3` (e.g., `1.1.1.1` reports 40 disjoint clusters), active Globalping/Check-Host probing is skipped completely (`0` active probe requests spent).

### 4.2 RIPEstat BGP & Route History (`src/deep/bgp.rs`, `src/deep/communities.rs`)
Queries three keyless `https://stat.ripe.net` endpoints (`5000 ms` per-call timeout):
1. `/data/prefix-overview/data.json?resource={ip}` → announced CIDR `prefix` and `origin_asns`.
2. `/data/looking-glass/data.json?resource={prefix}` → BGP route observations across RIPE RRC collectors.
3. `/data/routing-history/data.json?resource={prefix}&starttime=<365_days_ago>` → `asn_churn_12m` (distinct origin ASNs over the past 12 months; `>= 2` flags active IP leasing/reassignment).

**Adjacent-Hop Community Filter (`is_carrier_adjacent_to_origin`):** Carrier ingress geo-communities (NTT `2914:*`, Cogent `174:*`) are decoded **only** when that carrier appears immediately adjacent to the origin ASN (stripping trailing origin prepends) in `as_path`, preventing unrelated intermediate transit hops from polluting signals. Standard `65102:<ISO_3166_numeric>` communities are also decoded.

### 4.3 Local Network Signals (`src/deep/probe.rs`)
- **rDNS (PTR):** Direct PTR resolution (`<= 2000 ms`) + conservative geographic token matching (`parse_ptr_geo_hint`) for cloud regions (`ap-northeast-1`, `us-west-2`, etc.), ISP city/IATA hostname codes, and Chinese provincial reverse zones.
- **Unprivileged TCP Connect & RST RTT:** Concurrently connects to `[443, 80, 22, 53]` (`<= 1500 ms`):
  - Records open ports (`443`, `80`) in `open_tcp_ports` and fastest `Open` (`SYN-ACK`) RTT.
  - When unproxied (`!is_proxied`) and `ms >= 1`, also captures genuine remote `ConnectionRefused` (`Reset` RST) RTT as an unprivileged latency signal without requiring `CAP_NET_RAW`/root.
  - Feeds `open_tcp_ports` into Globalping and Check-Host.cc protocol ordering and fallback gating.

---

## 5. Stage 4 — Keyless Active Probing

Active probing strictly follows **`ICMP` → `TCP:443` → `TCP:80`** (`no traceroute / mtr`). If `probe_network` observed port `80` open and `443` closed locally without a proxy, the TCP order swaps to `TCP:80` → `TCP:443`.

### 5.1 Primary: Keyless Globalping (`src/deep/globalping.rs`)
1. **1-Hour Cached Probe Directory:** Fetches `GET https://api.globalping.io/v1/probes` (gzipped, cached at `$XDG_CACHE_HOME/iploc/globalping-probes.json` or `~/.cache/iploc/globalping-probes.json` for `3600 s`).
2. **Candidate Deduplication & Probe Selection:**
   - Selects up to **3** distinct candidate clusters separated by `>= 150 km`.
   - Per candidate, selects **2** online probes (max **6** probes total):
     - Probe 1 minimizes distance to the cluster center with a `-40 km` bonus if the probe matches `target_asn` within `250 km` (clamped at `0`).
     - Probe 2 lies within `max(d1 + 200, 400) km` and prefers a **different** ASN (`asn != asn1`) for network-path diversity.
   - `state` is attached **only** when `country == "US"` (Globalping rejects non-US state codes with HTTP 422).
3. **Measurement Execution & Resilience:**
   - Dispatches `POST /v1/measurements` (`type: "ping"`, `packets: 2`, omitting `ipVersion` for IP literal targets).
   - Reuses the first `measurement_id` in `locations` across fallback stages (`ICMP` → `TCP:443` → `TCP:80`) so the exact same vantages run each protocol.
   - **422 Relaxation Cascade:** Previous measurement ID → full `{country, state_if_US, city, asn}` → drop `asn` → drop `city + asn`.
   - **ETag Conditional Polling:** Polls `GET /v1/measurements/{id}` every `550 ms` using `If-None-Match` (`304` handling) up to `7000 ms` per stage. If a stage expires with zero finished results (`PollErr::Timeout`), the ladder advances cleanly to the next protocol instead of aborting early. Stops as soon as any probe records `rcv > 0` (`min_rtt_ms.is_some()`).

### 5.2 Worldwide Fallback & Third-Location Locator: Keyless Check-Host.cc (`src/deep/checkhost.rs`)

Check-Host.cc (`https://api.check-host.cc`) charges **1 quota credit per check regardless of node count**, making worldwide fan-outs cheap and effective as a fallback and global tie-breaker:

1. **Trigger A — Fallback (`should_fallback_to_checkhost`):** Fires when Globalping fails (`protocol_used == None`) **and** either:
   - Globalping hit an API/network/rate-limit error (anything not starting with `"target dropped"`), **or**
   - Local `probe_network` proved port `443` or `80` open (target is reachable, suggesting probe-side loss on Globalping). If Globalping already dropped ICMP and local TCP saw `443`/`80` open, Check-Host prioritizes the open TCP port first.
   - When Globalping drops all 3 protocols AND local TCP saw neither `443` nor `80` open, Check-Host fallback is skipped to avoid futile timeouts on firewalled hosts.
2. **Trigger B — Third-Location Locator:** When Globalping succeeds on protocol `P` yet `adjudicate` emits a third-location anomaly warning (`!is_anycast && warning.is_some()`), fires **1** worldwide Check-Host.cc sweep on `P` (`omits region` → ~59 nodes), merges its probes with Globalping's (`source: "globalping+check-host.cc"`), and re-runs `adjudicate`.
3. **Wire Compatibility & Data Hygiene:**
   - Uses `POST /ping` (`timeout: 1000`) and `POST /tcp` (`port: 443|80`, `timeout: 1500`) without `region`.
   - `parse_report_data` tolerates PHP's `"data": []` empty array before nodes respond, plus partial per-node entries, stopping early once `>= 45` nodes report and stay stable for 2 consecutive `500 ms` polls (or at `4000 ms`).
   - **Tor/Anonymous Node Filter:** Drops any node with `countryCode == "T1"`, `continent == "AN"`, key `T1-*`, or `city` containing `"onion"`.
   - **Verified Coordinate Repair (`resolve_node_coords`):** Prioritizes a curated city-coordinate table to fill Check-Host.cc's `null` node coordinates and override known corrupt node metadata (e.g., `IS-REY-Flokinet`, `DE-KOB-Starlink`), then validates remaining raw coordinates against `country_approx_coords` bounds (`<= 6000 km` large countries, `<= 2500 km` others).
   - **Integer Floor:** Treats integer `0 ms` (`connectiontime == 0`) with `status == 1` as `0.5 ms` (`<= 51 km` radius).

---

## 6. Stage 5 — Physics-Based Adjudication Hierarchy (`src/deep/adjudicate.rs`)

### 6.1 Optical Fiber Speed-of-Light Constants

Signals in standard single-mode optical fiber ($n \approx 1.468$) propagate at $v \approx 204,200\text{ km/s}$ (~$0.681c$):

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `FIBER_MAX_KM_PER_MS_RTT` | `102.1` | Physical upper bound for round-trip distance: $\frac{v}{2} = 102.1\text{ km/ms}$ |
| `FIBER_EXPECTED_KM_PER_MS_RTT` | `68.0` | Typical routed fiber distance-to-RTT ratio (accounts for indirect fiber paths and router hops) |
| `GEO_TOLERANCE_KM` | `150.0` | Geometric slack for probe vs cluster city coordinate approximations |
| `ANYCAST_MIN_PROBE_DIST_KM` | `1000.0` | Minimum inter-probe distance required to test disjoint speed-of-light disks |

### 6.2 Pairwise Speed-of-Light Anycast Invariant

For any two responding probes $i, j$ separated by $d(i, j) > 1000\text{ km}$, their speed-of-light disks cannot intersect on Earth if:

$$r_i \cdot 102.1 + r_j \cdot 102.1 + 150.0 < d(i, j)$$

- **Targeted Globalping (`< 10` probes):** $\ge 1$ disjoint pair proves `Anycast`.
- **Worldwide Check-Host.cc / Merged Sweep (`>= 10` probes):** Requires `>= 2` disjoint pairs (`detect_pairwise_anycast_min_pairs`) to prevent a single bad probe clock/coordinate from false-triggering Anycast.

### 6.3 Decision Priority Chain (`adjudicate`)

1. **Priority 1 — Anycast Detection (`VerdictConfidence::High` / `Medium`):**
   - Active disjoint SOL disks (`active_<proto>_anycast`, `High`, PoP summary deduplicated by fastest probe per country).
   - RIPE IPmap `anycast == true && num_clusters >= 3` (`ipmap_anycast`, `High`).
   - BGP communities spanning `>= 3` countries (`bgp_anycast`, `Medium`).

2. **Priority 2 — Active Physics Adjudication (`evaluate_active_probes`):**
   - For each candidate cluster $C$ and each valid probe $p$ (RTT $r_p$ at distance $d_{p,C}$):
     - **Refutation test:** If $d_{p,C} > r_p \cdot 102.1 + 150.0$, $C$ is **physically refuted**.
     - **Effective RTT:** Near probes ($d_{p,C} \le 400\text{ km}$, or closest probe if none within $400\text{ km}$) are scored by excess local RTT:
       $$\text{eff}_p = \max\!\left(0.1,\; r_p - \frac{d_{p,C}}{68.0}\right)$$
     - **Global L1 Residual:** Mean over all probes of $|r_p - d_{p,C}/68.0|$ plus a $1000\text{ ms}$ violation penalty if $r_p + 1.5 < d_{p,C}/102.1$.
   - Sort candidates by `(refuted ASC, effective_rtt_ms ASC, global_residual ASC, vote_count DESC)`.
   - **Third-Location Anomaly Detection & Worldwide Pinpointing:**
     - Triggers when **all** GeoIP candidate clusters are refuted, **or** the closest near probe ($d \le 250\text{ km}$) has excess RTT $> 40\text{ ms}$ (`hosting == true`) or $> 55\text{ ms}$ (general).
     - If worldwide Check-Host.cc probes are available (`try_locate_third_location`): finds the globally fastest probe (`r_min <= 25.0 ms`) that is **not** SOL-refuted by any other probe.
       - If `r_min <= 5.0` and margin to next-closest country `>= 5.0 ms` → `High` confidence with city + country (`active_<proto>_global`).
       - Else if `r_min <= 15.0` and country margin `>= 8.0 ms` → `Medium` confidence with city + country.
       - Else (`r_min <= 25.0 ms`) → `Medium` confidence at country level.
     - Otherwise (Globalping-only, or no worldwide probe within `25 ms`) → emits an anomaly warning and downgrades confidence (`Inconclusive` or `Medium` if strong relative margin).
   - **Standard Candidate Margins:** Let $\Delta = \text{eff}_{\text{runner\_up}} - \text{eff}_{\text{best}}$ and $\text{ratio} = \text{eff}_{\text{runner\_up}} / \max(0.1, \text{eff}_{\text{best}})$:
     - `High` (`!best.refuted && eff < 25 ms`): either all others refuted (requiring `eff < 3 ms && delta >= 7 ms` when spread `< 300 km`), or `delta >= 15 ms && ratio >= 2.5`.
     - `Medium` (`!best.refuted`): either all others refuted, tight metro separation (`spread < 300 km && eff < 3 ms && runner_up >= 10 ms && ratio >= 3.0`), or `spread >= 300 km && delta >= 8 ms && ratio >= 1.5`.
     - Otherwise falls through to passive signals (active RTTs within noise).

3. **Priority 3 — Cross-Border Metro (`< 150 km`):** Checks `try_bgp_verdict`; otherwise returns `Inconclusive` (`method: "cross_border_metro"`).

4. **Priority 4 — Passive BGP Communities (`try_bgp_verdict`):**
   - Weighted per-country score across decoded communities: `city` match = `+3`, named carrier tag = `+2`, `ISO-3166` = `+1`. Requires a strict lead (`top > second`).
   - **Foreign Transit Peering Guard:**
     - On `RegionalConflict` (all GeoIP providers agree on one country, differing only on city/region), rejects foreign-country BGP tags unless corroborated by RIPE IPmap, and rejects same-country country-only tags without a city match.
     - On `Unanimous` or `Majority`, rejects out-of-consensus BGP countries when `asn_churn_12m < 2` and IPmap does not corroborate — preventing international peering PoPs (e.g., China Unicom peering with NTT in Osaka) from hijacking stable domestic ISPs.

5. **Priority 5 — Passive RIPE IPmap Cached Hit:** Accepted (`Medium`) when `im.min_rtt_ms < 30.0 ms` (unless `RegionalConflict` in the same country with `im.city == None`).

6. **Priority 6 — Uncontested Consensus:** For `Unanimous` / `Majority` under `--deep` where `!should_auto_verify(consensus)` (`High` if `Unanimous` + PTR hint, else `Medium`).

7. **Priority 7 — Inconclusive:** Aggregates probe failures, lack of unambiguous BGP signals, 12-month ASN churn notes, and PTR hints transparently without guessing.

---

## 7. Worked Examples

| IP | Scenario | Consensus Stage | Deep Verification Execution | Final Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **`108.165.201.139`** | Leased IPv4 block (`jp1.com`) | `Conflict` (`8857 km`: 4 Japan vs 4 Utah) | Auto-triggered. Globalping ICMP: Tokyo `0.94 ms` (`<= 96 km`, SOL-refutes Utah) vs Draper UT `108.09 ms`; NTT `2914:1408` = Tokyo; 5 ASNs in 12m; IPmap `8.98 ms` Tokyo | **`Tokyo, Japan (JP)`** (`High`, `active_icmp`) |
| **`1.1.1.1`** | Global Anycast DNS | Majority Brisbane (`< 300 km` or `--deep`) | RIPE IPmap returns `anycast: true`, `40` clusters → **short-circuits Globalping/Check-Host** (`0` active probes spent) | **`Anycast network`** (`High`, `ipmap_anycast`) |
| **`110.242.68.66`** | Chinese ISP IPv4 blocking probes | `RegionalConflict` within `CN` (`1126 km`: Baoding vs Chengde vs Shanghai) | Auto-triggered. Globalping probes in Beijing/Shanghai hit 100% loss/timeout; local ports closed → skips Check-Host; BGP foreign-peering guard blocks NTT Osaka `2914:1403` override (`churn = 1`) | **`Inconclusive`** (no false Japan claim) |
| **Third-Location Anomaly** | Stale GeoIP splits US vs GB while host sits in SG | `Conflict` (Orem UT vs London GB) | Globalping ICMP returns `185 ms` UT / `170 ms` GB → exceeds excess RTT threshold → triggers 1 Check-Host.cc sweep → `SG-SIN` measures `2.0 ms` (uncontradicted by all other probes) | **`Singapore (SG)`** (`High`, `active_icmp_global` + outdated-GeoIP warning) |
