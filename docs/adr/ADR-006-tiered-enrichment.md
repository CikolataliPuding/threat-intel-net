# ADR-006: Tiered enrichment with cache-aside, token-bucket rate limiter and circuit breaker

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-05
- **Decision owner:** Enrichment, data and security (Role 3)
- **Related requirements:** FR-06, FR-07, NFR-01, NFR-05, NFR-07, NFR-10, NFR-14

## Context
Enrichment is the only step of the pipeline that leaves our network. It is bounded by:

- **Free quotas.** AbuseIPDB allows about 1000 checks/day, VirusTotal about 4/min and 500/day
  (Section 13.2). Section 23 assumes 10,000 distinct public IPs/day in a real deployment.
- **Latency.** Detection→block must stay under 10 s on average (NFR-01); one slow provider must
  not hold an event for long.
- **Availability.** A provider outage, 5xx or 429 must not stop the pipeline (NFR-07, Rule 6).
- **Privacy.** Private and reserved IPs must never leave the system (FR-06, Rule 5); only the IP
  is ever sent (Section 20.4).
- **Two engine instances** (ADR-012) share quotas, so any counter must be shared too.
- **Spoofing and poisoning** (T-03, T-04): an IP that only sent SYNs or probes should not cost
  quota, and reputation alone must not block (NFR-10).

## Considered Alternatives
1. **Query every source on every event** — simplest, freshest data. Con: a brute-force of 200
   attempts costs 200 AbuseIPDB and 200 VirusTotal calls; VirusTotal's 4/min is exhausted in the
   first minute of the first attack; every event waits on two HTTP round trips; one provider
   outage adds a 3 s timeout to every event.
2. **Query all sources once per IP, cached, without tiering or resilience** — fixes repeated
   lookups. Con: VirusTotal is still spent on clearly good and clearly bad IPs; scans with
   spoofed sources still burn quota; a down provider still adds the full timeout to every new IP.
3. **Tiered enrichment behind cache-aside, a shared token bucket and a per-provider circuit
   breaker** (this decision).
4. **Batch enrichment off the hot path** (a separate worker enriches in the background, the score
   is recomputed later) — no latency cost. Con: the first decision for an IP is made without
   reputation; needs re-scoring and a second decision path; more moving parts than the course
   allows.

## Decision
Alternative 3, because it is the only option that keeps both quota use and worst-case latency
bounded while an external service is failing.

**Tiers** (`Enricher`, Section 13.2):
0. If every event of the IP in the window is `connection` or `http_probe`
   (`enrichment.skip_external_for_event_types_only`), external providers are `skipped`
   (`reason: event_types_only`). Spoofable traffic costs no quota.
1. Local sources always run: internal history, GeoIP, and — for private lab IPs — the mock
   adapter. They need no cache, rate limit or breaker.
2. AbuseIPDB (`tier = primary`) runs for public IPs.
3. VirusTotal (`tier = secondary`) runs only when the primary verdict is ambiguous:
   `abuse_confidence` within `enrichment.virustotal_when_abuseipdb_between` (20–79) or no primary
   result (error, rate limited, circuit open). Otherwise it is `skipped` (`reason: tiered_policy`).

The tier is an attribute of the adapter class, so a new source is still one new class plus one
factory registration (NFR-05); the `Enricher` does not know provider names.

**Guard for private IPs:** external adapters inherit from `ExternalThreatIntelAdapter`, whose
`lookup()` returns `not_applicable` for any non-public IP before the subclass code runs. The
`Enricher` checks the same condition first (defence in depth); a unit test asserts that no
HTTP request is made for private, loopback, link-local or reserved addresses.

**Order of the resilience steps for one external call:** cache → circuit breaker → rate limiter
→ HTTP call (3 s timeout) → write cache, record success/failure. The breaker comes before the
token bucket so that an open circuit does not burn tokens.

- **Cache-aside** in Redis: `ti:{provider}:{ip}`, TTL 6 h for AbuseIPDB, 12 h for VirusTotal, 1 h
  for a negative result (no reports). A hit returns status `cached`.
- **Token bucket** in Redis, `rl:{provider}`, refilled continuously and consumed atomically with
  a Lua script, so both engine instances share one quota. Rates live in
  `policy.yaml > enrichment.rate_limits` (`per_minute` → capacity n, `per_day` → capacity n/24).
  An empty bucket returns `rate_limited` immediately; the pipeline never waits for a token.
- **Circuit breaker** in Redis, `cb:{provider}`: 5 consecutive failures (timeout, connection
  error, 5xx, 429) → `OPEN` for 60 s (`circuit_open`, no calls) → `HALF_OPEN` lets exactly one
  trial call through (a `SET NX` trial lock), success closes, failure reopens. State is readable
  by the panel and exported as `threatnet_circuit_state`.
- **Redis unavailable** (Section 21, degraded mode): external calls are not made (`skipped`,
  `reason: degraded`) because neither the cache nor the quota can be enforced.

**Completeness** (Section 10.3) is computed over providers that report reputation (AbuseIPDB,
VirusTotal, mock — not GeoIP), ignoring `not_applicable` ones: `full` if every remaining
provider is `ok` or `cached`; `none` if none is; otherwise `partial`. A tiered `skipped` therefore
makes the result `partial`, as in the Section 10.3 example, and `none` means exactly "no
reputation data", which is the condition Section 13.3 uses to drop the reputation weight.

## Consequences
- Positive: quota use is bounded per IP per TTL instead of per event; VirusTotal is spent only
  where it can change the decision; a provider outage costs at most five 3 s timeouts before the
  breaker opens; quotas and breaker state are shared by both engine instances and visible on the
  panel; all of it is testable without the internet (respx, fakeredis, injected clock).
- Negative / accepted trade-off:
  - **Second opinion lost:** an IP with AbuseIPDB 85 is never checked on VirusTotal even if VT
    would disagree.
  - **Freshness:** a reputation can be up to 12 h old; an IP that turns bad is seen late.
  - **Cold cache after a Redis restart:** the first minutes after recovery spend quota again.
  - **Quota exhaustion at real volume** (Section 23, R-03) still ends in `rate_limited` and
    internal-only scores; reported as a finding, not solved.
  - Two engine instances may each make one call for the same IP at the same moment (no
    single-flight lock); accepted, at most one extra call per IP per TTL.
- Affected quality attributes: availability (+), performance (+), cost/quota (+), modifiability
  (+), correctness (−, second opinion and freshness).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: a paid API plan removes the quota pressure, or lab
  measurements show the ambiguous band (20–79) sends too many or too few IPs to VirusTotal.
