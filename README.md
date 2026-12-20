# B2B Buying Signals Fusion & Change Monitor (Funding + Hiring + 3-Layer Stack)

Replace 4 disconnected enrichment scrapers and brittle glue code with **one unified Account Intent Radar**. In a single zero-proxy run, fuse **3-Layer Tech Stack Convergence** (HTML Frontend + DNS Hidden SaaS + ATS JD Internal Backend/AI), **7-ATS Active Hiring Signals**, **US SEC EDGAR Form D Funding & First-Time Raiser History**, **Multi-Signal Startup Domain Resolution**, **Transparent A+–C Lead Grading**, **Verbatim Evidence Snippets**, and **Weekly Persistent Change Diffs** — ready for **Clay, n8n, Make, CRMs, and AI Agents (MCP)**.

> **Zero browsers, zero residential proxies, transparent proof on every signal:** Built on concurrent Python 3.12 stdlib HTTP/DoH/XML pipelines so 100% of your budget buys verified multi-source intelligence instead of wasted browser compute.

---

## What makes this Actor impossible to replace with a single-purpose scraper

| Capability | Typical Point Scrapers | B2B Buying Signals Fusion (`b2b-buying-signals-fusion`) |
| :--- | :--- | :--- |
| **3-Layer Tech Stack Convergence** | HTML scripts only (misses backend & internal SaaS) | **Merges HTML (150+) + DNS TXT Hidden SaaS (85+) + ATS JD Internal Stack (70+)** into one deduplicated `unified_tech_stack` & flags multi-layer confirmed tools |
| **Compound Buying Triggers** | Single disconnected fields | **Cross-pillar triggers** (`FRESHLY_FUNDED_AND_HIRING_GTM`, `FUNDED_HIRING_EXEC`, `FUNDED_WITH_SECURITY_GAP`, `ENTERPRISE_STACK_SCALING`) |
| **Transparent Lead Grade (`A+`–`C`)** | Black-box score | **Exact `intent_score_breakdown`** (Funding + Hiring + Stack Maturity + Compound Urgency) + factual `why_now_signals` ready for your own LLM |
| **Verifiable Evidence Proof** | Trust-me booleans | **Verbatim `evidence_snippets`** — raw DNS TXT records, JD excerpts, SEC Form D XML URLs, and domain-match proof so SDRs verify in 1 second |
| **Persistent Weekly Change Tracking** | One-shot snapshot | **Named KV Store Diff (`trackChanges: true`)** with 2-run removal hysteresis & degraded-run protection |
| **Two Turnkey Modes** | Single rigid flow | **`account_list`** (ABM Target Account Radar) OR **`funded_startup_discovery`** (SEC Form D → Verified Domain → Full Stack & Hiring) |

---

## Two Workflows

### 1. `account_list` (Default — ABM Target Account Intent Radar)
Pass any list of target company domains (`linear.app`, `clay.com`, `stripe.com`). In one run, get back:
- 3-Layer `unified_tech_stack` (Web + DNS Hidden SaaS + ATS JD Internal Backend/AI/GTM)
- Active open roles across 7 modern ATS platforms + open executive role links
- Recent SEC Form D funding cross-check
- Transparent `lead_grade` (`A+`, `A`, `B`, `C`), `intent_score_breakdown`, `compound_triggers`, `why_now_signals`, and `evidence_summary`

### 2. `funded_startup_discovery` (Freshly Funded Startup Pipeline)
Pull recent operating US startups straight from SEC EDGAR Form D (auto-filtering ~65% hedge funds/SPVs), resolve their official domains using multi-signal verification (brand title + SEC city/phone/executive + corporate MX + RDAP year), and automatically enrich every verified startup domain with Domain Intel + 7-ATS Hiring + Lead Grade.

---

## Example Input

```json
{
  "mode": "account_list",
  "domains": [
    "linear.app",
    "clay.com",
    "stripe.com"
  ],
  "checkSecFunding": true,
  "trackChanges": false,
  "outputProfile": "standard",
  "maxConcurrency": 5
}
```

---

## Transparent Pricing (`$10.00 / 1,000` Enriched Accounts — `$0.01 / account`)

- **Single unified Pay-Per-Event (`account-profile-enriched`)**: \$0.01 per enriched account profile (all 3 pillars + 3-layer stack convergence + grading + evidence + optional Diff tracking included).
- **Fair Billing**: Accounts where zero live pillars succeed are **\$0** (never billed).
- **AI Agent / MCP Ready**: Set `"outputProfile": "compact"` for a ~60% smaller token-optimized JSON card in Claude, ChatGPT, or Cursor via Apify MCP Server.

---

## Need just one standalone pillar at bulk volume (`$1.50–$2.00 / 1,000`)?

* **[Domain Tech Stack, Hidden SaaS, Security & Change Monitor](https://apify.com/ghgh0235/domain-intel-actor)** (\$1.50 / 1k)
* **[Modern ATS Hiring Signals, JD Tech Stack & Change Monitor (7 ATS)](https://apify.com/ghgh0235/ats-hiring-signals-actor)** (\$1.50 / 1k)
* **[SEC Form D Startup Funding, Domain Resolution & Executive Signals](https://apify.com/ghgh0235/sec-form-d-funding-actor)** (\$2.00 / 1k)
