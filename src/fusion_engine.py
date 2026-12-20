"""All-in-One B2B Buying Signals Fusion Engine (Funding + 7-ATS Hiring + 3-Layer Stack + Diff).

Combines three complementary public intelligence pillars into one transparent Account Intent Card:
  1. Domain Intelligence (150+ web tech, 85+ hidden DNS SaaS + TXT proof, RDAP age, DMARC/TLS, AI readiness)
  2. 7-ATS Hiring & JD Internal Tech Stack (Greenhouse, Ashby, Lever, Workable, SmartRecruiters, Recruitee, BreezyHR)
  3. US SEC EDGAR Form D Funding + CIK First-Time Raiser History + Multi-Signal Domain Resolution

Unique fusion-only moat signals:
  - 3-Layer Tech Stack Convergence (HTML Frontend + DNS Hidden SaaS + ATS JD Internal Backend/Cloud/Data/AI)
  - High-WTP Compound Buying Triggers (FRESHLY_FUNDED_AND_HIRING_GTM, FUNDED_HIRING_EXEC, FUNDED_WITH_SECURITY_GAP, ENTERPRISE_STACK_SCALING)
  - Transparent Lead Grade (A+ / A / B / C) with full `intent_score_breakdown` (zero black box)
  - Factual `why_now_signals` + verbatim `evidence_snippets` (ready for Clay/n8n/LLM pipelines)
  - Persistent Weekly Change Tracking (per-entity KV snapshots with 2-run removal hysteresis)
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from src import ats_engine, domain_engine, sec_engine

SCHEMA_VERSION = "1.0"
STATE_SCHEMA_VERSION = 1
DEFAULT_STATE_STORE = "b2b-fusion-state"

ENTERPRISE_SIGNALS = frozenset(
    {"Okta", "Vanta", "Drata", "Snowflake", "Databricks", "Salesforce", "Kubernetes", "Datadog", "NetSuite", "Workday"}
)


@dataclass(frozen=True)
class FusionOptions:
    mode: str = "account_list"  # "account_list" | "funded_startup_discovery"
    check_sec_funding: bool = True
    days_back: int = 7
    max_accounts: int = 15
    industry_filter: str = ""
    state_filter: str = ""
    timeout_seconds: float = 10.0


def sanitize_store_name(raw: str | None, default: str = DEFAULT_STATE_STORE) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")[:63]
    return cleaned or default


def make_entity_key(canonical_id: str) -> str:
    return f"v1_{hashlib.sha256(canonical_id.strip().lower().encode('utf-8')).hexdigest()[:24]}"


def merge_three_layer_tech_stack(
    web_tech: list[str],
    hidden_dns_saas: list[str],
    jd_internal_tech: list[str],
) -> tuple[list[str], dict[str, list[str]]]:
    """Converge HTML frontend + DNS hidden SaaS + ATS JD internal tech into one deduplicated 3-layer stack."""
    canonical_map: dict[str, str] = {}
    layers_by_tool: dict[str, list[str]] = {}

    def _add(tools: list[str], layer: str) -> None:
        for raw in tools or []:
            label = str(raw).strip()
            if not label:
                continue
            norm = re.sub(r"[^a-z0-9]+", "", label.lower())
            if not norm:
                continue
            # Normalize slight naming differences across layers (e.g. "Google Workspace / Search Console" vs "Google Workspace")
            if norm.startswith("googleworkspace"):
                norm = "googleworkspace"
            elif norm.startswith("anthropic"):
                norm = "anthropic"
            elif norm.startswith("atlassian"):
                norm = "atlassian"

            if norm not in canonical_map:
                canonical_map[norm] = label
            display = canonical_map[norm]
            layers_by_tool.setdefault(display, [])
            if layer not in layers_by_tool[display]:
                layers_by_tool[display].append(layer)

    _add(hidden_dns_saas, "DNS")
    _add(jd_internal_tech, "JD")
    _add(web_tech, "Web")

    # Prioritize multi-layer confirmed tools first, then DNS/JD/Web alphabetically
    ordered = sorted(
        layers_by_tool.keys(),
        key=lambda t: (-len(layers_by_tool[t]), 0 if "DNS" in layers_by_tool[t] else (1 if "JD" in layers_by_tool[t] else 2), t),
    )
    return ordered, layers_by_tool


def lookup_company_recent_sec_funding(company_hint: str, timeout: float = 6.0) -> dict[str, Any] | None:
    """Fast lookup of recent SEC Form D filings (last 365d) matching a company name/brand."""
    clean = re.sub(r"[^a-zA-Z0-9\s]+", " ", (company_hint or "").strip()).strip()
    if len(clean) < 3:
        return None
    opts = sec_engine.FormDOptions(
        days_back=365,
        max_filings=3,
        query=f'"{clean}"',
        exclude_pooled_funds=True,
        include_amendments=False,
        include_prior_history=False,
        resolve_domains=False,
        timeout_seconds=timeout,
        throttle_seconds=0.16,
    )
    try:
        rows = sec_engine.extract_form_d_filings(opts)
    except Exception:
        return None

    clean_low = clean.lower()
    for row in rows:
        cname = str(row.get("company_name") or "").lower()
        if clean_low in cname and row.get("is_operating_startup"):
            return row
    return None


def score_and_grade_account(
    *,
    domain_data: dict[str, Any] | None,
    ats_data: dict[str, Any] | None,
    sec_data: dict[str, Any] | None,
) -> tuple[int, str, dict[str, int], list[str], list[str]]:
    """Compute transparent 0-100 Composite Intent Score, Lead Grade (A+/A/B/C),
    exact score breakdown, high-WTP compound triggers, and factual why-now signals.
    """
    funding_pts = 0
    hiring_pts = 0
    stack_pts = 0
    urgency_pts = 0

    compound_triggers: list[str] = []
    why_now: list[str] = []

    # 1. Funding pillar (up to 35 pts)
    has_recent_funding = False
    amount_sold = 0.0
    if sec_data and sec_data.get("is_operating_startup"):
        has_recent_funding = True
        amount_sold = float(sec_data.get("amount_sold_usd") or sec_data.get("total_offering_usd") or 0.0)
        funding_pts += 20
        if amount_sold >= 1_000_000:
            funding_pts += 10
        elif amount_sold >= 250_000:
            funding_pts += 5
        if sec_data.get("is_first_time_raiser"):
            funding_pts += 5

        amt_str = f"${amount_sold / 1_000_000:.1f}M" if amount_sold >= 1_000_000 else (f"${amount_sold:,.0f}" if amount_sold > 0 else "undisclosed")
        stage_tag = " (first-time SEC raiser)" if sec_data.get("is_first_time_raiser") else ""
        why_now.append(f"Filed SEC Form D on {sec_data.get('filing_date', 'recent')} raising {amt_str}{stage_tag}")

    # 2. Hiring pillar (up to 35 pts)
    open_roles = int((ats_data or {}).get("total_open_roles") or 0)
    gtm_roles = int((ats_data or {}).get("sales_gtm_roles") or 0)
    ai_roles = int((ats_data or {}).get("ai_ml_roles") or 0)
    exec_roles = int((ats_data or {}).get("executive_roles") or 0)
    new_7d = int((ats_data or {}).get("new_roles_last_7d") or 0)

    if open_roles >= 25:
        hiring_pts += 15
    elif open_roles >= 8:
        hiring_pts += 11
    elif open_roles >= 1:
        hiring_pts += 6
    if gtm_roles >= 2:
        hiring_pts += 7
    if ai_roles >= 1:
        hiring_pts += 5
    if exec_roles >= 1:
        hiring_pts += 8
    hiring_pts = min(35, hiring_pts)

    if open_roles > 0:
        ats_name = (ats_data or {}).get("ats_provider", "ATS")
        why_now.append(
            f"Actively hiring {open_roles} roles on {ats_name} "
            f"(Eng: {(ats_data or {}).get('engineering_roles', 0)}, AI/ML: {ai_roles}, Sales/GTM: {gtm_roles}, Exec: {exec_roles}, +{new_7d} in 7d)"
        )

    # 3. 3-Layer Stack & Maturity pillar (up to 20 pts)
    hidden_saas = list((domain_data or {}).get("hidden_saas") or [])
    web_tech = list((domain_data or {}).get("web_technologies") or [])
    jd_tech = list((ats_data or {}).get("hired_tech_stack") or [])
    unified_stack, _ = merge_three_layer_tech_stack(web_tech, hidden_saas, jd_tech)

    if len(unified_stack) >= 12:
        stack_pts += 12
    elif len(unified_stack) >= 5:
        stack_pts += 8
    elif len(unified_stack) >= 1:
        stack_pts += 4
    ent_hits = [t for t in unified_stack if t in ENTERPRISE_SIGNALS]
    if ent_hits:
        stack_pts += min(8, len(ent_hits) * 3)
    stack_pts = min(20, stack_pts)

    if ent_hits:
        why_now.append(f"Enterprise infrastructure verified across layers: {', '.join(ent_hits[:5])}")

    # 4. Actionable Urgency / Compound Buying Triggers (up to 10 pts)
    dmarc_policy = str((domain_data or {}).get("dmarc_policy") or "")
    sec_score = int((domain_data or {}).get("security_score") or 0)
    has_sec_gap = (
        domain_data is not None
        and not domain_data.get("http_blocked")
        and (dmarc_policy in ("missing", "none") or (0 < sec_score < 50))
    )

    if has_recent_funding and gtm_roles >= 2:
        compound_triggers.append("FRESHLY_FUNDED_AND_HIRING_GTM")
        urgency_pts += 5
    if has_recent_funding and exec_roles >= 1:
        compound_triggers.append("FUNDED_HIRING_EXEC")
        urgency_pts += 5
    if has_recent_funding and has_sec_gap:
        compound_triggers.append("FUNDED_WITH_SECURITY_GAP")
        urgency_pts += 4
        why_now.append(f"Post-raise security gap: DMARC={dmarc_policy}, security_score={sec_score}/100")
    if len(ent_hits) >= 2 and (open_roles >= 5 or gtm_roles >= 2):
        compound_triggers.append("ENTERPRISE_STACK_SCALING")
        urgency_pts += 3
    if gtm_roles >= 3 and ai_roles >= 1:
        compound_triggers.append("ACTIVE_GTM_AND_AI_HIRING")
        urgency_pts += 3
    if has_sec_gap and not has_recent_funding and len(hidden_saas) >= 4:
        compound_triggers.append("SECURITY_DELIVERABILITY_GAP")
        why_now.append(f"Email security gap despite active SaaS stack (DMARC={dmarc_policy})")

    urgency_pts = min(10, urgency_pts)

    total_score = min(100, funding_pts + hiring_pts + stack_pts + urgency_pts)
    if total_score >= 75:
        grade = "A+"
    elif total_score >= 55:
        grade = "A"
    elif total_score >= 35:
        grade = "B"
    else:
        grade = "C"

    breakdown = {
        "funding_points": funding_pts,
        "hiring_points": hiring_pts,
        "stack_maturity_points": stack_pts,
        "compound_urgency_points": urgency_pts,
    }
    return total_score, grade, breakdown, compound_triggers, why_now


def build_fused_profile(
    *,
    account_name: str,
    domain: str,
    domain_data: dict[str, Any] | None,
    ats_data: dict[str, Any] | None,
    sec_data: dict[str, Any] | None,
) -> dict[str, Any]:
    """Assemble one flat, Clay/n8n/MCP-ready Fused Account Intent Card with transparent evidence."""
    checked_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    web_tech = list((domain_data or {}).get("web_technologies") or [])
    hidden_saas = list((domain_data or {}).get("hidden_saas") or [])
    jd_tech = list((ats_data or {}).get("hired_tech_stack") or [])
    unified_stack, layers_by_tool = merge_three_layer_tech_stack(web_tech, hidden_saas, jd_tech)

    score, grade, breakdown, triggers, why_now = score_and_grade_account(
        domain_data=domain_data,
        ats_data=ats_data,
        sec_data=sec_data,
    )

    # Combine verifiable raw evidence from all 3 pillars
    evidence: list[str] = []
    if sec_data and sec_data.get("sec_xml_url"):
        evidence.append(f"SEC[{sec_data.get('filing_date', '')}]: {sec_data['sec_xml_url']}")
    if sec_data and sec_data.get("domain_match_evidence"):
        evidence.append(f"DOMAIN_MATCH: {sec_data['domain_match_evidence']}")
    for ev in list((domain_data or {}).get("evidence_snippets") or [])[:3]:
        evidence.append(ev)
    for ev in list((ats_data or {}).get("jd_tech_evidence") or [])[:3]:
        evidence.append(f"JD[{ev}]")

    pillars_succeeded = 0
    if domain_data and (
        (isinstance(domain_data.get("http_status"), int) and 200 <= int(domain_data["http_status"]) < 400 and not domain_data.get("http_blocked"))
        or bool(hidden_saas)
        or domain_data.get("email_provider") not in (None, "", "No MX Record", "Skipped", "Unknown / Custom")
    ):
        pillars_succeeded += 1
    if ats_data and ats_data.get("ats_provider") not in (None, "", "Not Found") and not ats_data.get("error"):
        pillars_succeeded += 1
    if sec_data and sec_data.get("is_operating_startup"):
        pillars_succeeded += 1

    return {
        "schema_version": SCHEMA_VERSION,
        "account_name": account_name or (domain.split(".")[0].title() if domain else ""),
        "domain": domain,
        "lead_grade": grade,
        "composite_intent_score": score,
        "intent_score_breakdown": breakdown,
        "pillars_succeeded": pillars_succeeded,
        "compound_triggers": triggers,
        "compound_triggers_summary": ", ".join(triggers),
        "why_now_signals": why_now,
        "why_now_summary": " | ".join(why_now),
        # 3-Layer Tech Stack Convergence
        "unified_tech_stack": unified_stack[:30],
        "unified_tech_count": len(unified_stack),
        "unified_tech_summary": ", ".join(unified_stack[:18]),
        "multi_layer_confirmed_tech": [t for t in unified_stack if len(layers_by_tool.get(t, [])) >= 2],
        "hidden_dns_saas_summary": ", ".join(hidden_saas),
        "jd_internal_tech_summary": (ats_data or {}).get("hired_tech_stack_summary", ""),
        "web_tech_summary": ", ".join(web_tech),
        # Domain & Security Pillar
        "http_status": (domain_data or {}).get("http_status"),
        "is_parked_domain": bool((domain_data or {}).get("is_parked_domain", False)),
        "email_provider": (domain_data or {}).get("email_provider") or (sec_data or {}).get("email_provider_hint") or "",
        "domain_age_years": (domain_data or {}).get("domain_age_years"),
        "security_score": (domain_data or {}).get("security_score"),
        "dmarc_policy": (domain_data or {}).get("dmarc_policy"),
        "has_llms_txt": (domain_data or {}).get("has_llms_txt"),
        "ai_readiness_score": (domain_data or {}).get("ai_readiness_score"),
        "linkedin_url": (domain_data or {}).get("linkedin_url"),
        # Hiring Pillar
        "ats_provider": (ats_data or {}).get("ats_provider") or "Not Found",
        "total_open_roles": int((ats_data or {}).get("total_open_roles") or 0),
        "engineering_roles": int((ats_data or {}).get("engineering_roles") or 0),
        "ai_ml_roles": int((ats_data or {}).get("ai_ml_roles") or 0),
        "sales_gtm_roles": int((ats_data or {}).get("sales_gtm_roles") or 0),
        "executive_roles": int((ats_data or {}).get("executive_roles") or 0),
        "new_roles_last_7d": int((ats_data or {}).get("new_roles_last_7d") or 0),
        "executive_role_links": list((ats_data or {}).get("executive_role_links") or []),
        # SEC Funding Pillar
        "sec_cik": (sec_data or {}).get("cik") or "",
        "funding_filing_date": (sec_data or {}).get("filing_date") or "",
        "funding_amount_sold_usd": (sec_data or {}).get("amount_sold_usd"),
        "funding_total_offering_usd": (sec_data or {}).get("total_offering_usd"),
        "is_first_time_raiser": (sec_data or {}).get("is_first_time_raiser"),
        "funding_stage_hint": (sec_data or {}).get("funding_stage_hint") or "",
        "domain_match_confidence": (sec_data or {}).get("domain_match_confidence") or ("direct_input" if domain else "unresolved"),
        "primary_executive_name": (sec_data or {}).get("primary_executive_name") or "",
        "primary_executive_linkedin_search": (sec_data or {}).get("primary_executive_linkedin_search") or "",
        "sec_xml_url": (sec_data or {}).get("sec_xml_url") or "",
        # Verifiable Raw Evidence
        "evidence_snippets": evidence[:8],
        "evidence_summary": " | ".join(evidence[:5]),
        "checked_at_utc": checked_at,
    }


def apply_fusion_diff(
    profile: dict[str, Any],
    previous: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Persistent account-level Change Tracking with 2-run removal hysteresis and degraded-run protection."""
    empty_diff: dict[str, Any] = {
        "change_status": "baseline_initialized",
        "has_changes": False,
        "added_unified_tech": [],
        "removed_unified_tech": [],
        "open_roles_delta": 0,
        "new_compound_triggers": [],
        "intent_score_delta": 0,
        "diff_summary": "",
    }
    degraded = int(profile.get("pillars_succeeded") or 0) == 0

    def _make_snap(effective_tech: list[str], streaks: dict[str, int], fails: int = 0) -> dict[str, Any]:
        return {
            "schema_version": STATE_SCHEMA_VERSION,
            "domain": profile.get("domain") or "",
            "account_name": profile.get("account_name") or "",
            "checked_at_utc": profile.get("checked_at_utc"),
            "unified_tech_stack": sorted(set(effective_tech)),
            "total_open_roles": int(profile.get("total_open_roles") or 0),
            "executive_roles": int(profile.get("executive_roles") or 0),
            "compound_triggers": sorted(set(profile.get("compound_triggers") or [])),
            "composite_intent_score": int(profile.get("composite_intent_score") or 0),
            "missing_tech_streaks": streaks,
            "consecutive_failures": fails,
        }

    if not previous or previous.get("schema_version") != STATE_SCHEMA_VERSION:
        if degraded:
            empty_diff["change_status"] = "degraded_skipped"
            empty_diff["diff_summary"] = "Skipped baseline save (no live pillars succeeded)."
            return empty_diff, None
        empty_diff["diff_summary"] = "Baseline intent profile saved; future runs will track stack, hiring, and funding changes."
        return empty_diff, _make_snap(profile.get("unified_tech_stack") or [], {})

    if degraded:
        fails = int(previous.get("consecutive_failures") or 0) + 1
        preserved = dict(previous)
        preserved["consecutive_failures"] = fails
        empty_diff["change_status"] = "degraded_skipped"
        empty_diff["diff_summary"] = "Transient failure skipped to protect healthy baseline."
        return empty_diff, preserved

    prev_tech = set(previous.get("unified_tech_stack") or [])
    curr_tech = set(profile.get("unified_tech_stack") or [])
    prev_streaks = dict(previous.get("missing_tech_streaks") or {})

    added_tech = sorted(curr_tech - prev_tech)
    removed_tech: list[str] = []
    next_streaks: dict[str, int] = {}
    retained_tech = set(curr_tech)
    for t in sorted(prev_tech - curr_tech):
        st = int(prev_streaks.get(t, 0)) + 1
        if st >= 2:
            removed_tech.append(t)
        else:
            retained_tech.add(t)
            next_streaks[t] = st

    roles_delta = int(profile.get("total_open_roles") or 0) - int(previous.get("total_open_roles") or 0)
    score_delta = int(profile.get("composite_intent_score") or 0) - int(previous.get("composite_intent_score") or 0)
    new_triggers = sorted(set(profile.get("compound_triggers") or []) - set(previous.get("compound_triggers") or []))

    notes: list[str] = []
    if new_triggers:
        notes.append(f"New triggers: {', '.join(new_triggers)}")
    if added_tech:
        notes.append(f"+Tech: {', '.join(added_tech[:5])}")
    if removed_tech:
        notes.append(f"-Tech: {', '.join(removed_tech[:4])}")
    if abs(roles_delta) >= 2:
        sign = "+" if roles_delta > 0 else ""
        notes.append(f"Open roles {sign}{roles_delta}")
    if abs(score_delta) >= 10:
        sign = "+" if score_delta > 0 else ""
        notes.append(f"Intent score {sign}{score_delta}")

    has_changes = bool(notes)
    diff_out = {
        "change_status": "changed" if has_changes else "unchanged",
        "has_changes": has_changes,
        "added_unified_tech": added_tech,
        "removed_unified_tech": removed_tech,
        "open_roles_delta": roles_delta,
        "new_compound_triggers": new_triggers,
        "intent_score_delta": score_delta,
        "diff_summary": "; ".join(notes) if notes else "No material changes since last check.",
    }
    return diff_out, _make_snap(sorted(retained_tech), next_streaks, 0)


def compact_fusion_record(profile: dict[str, Any]) -> dict[str, Any]:
    """Compact LLM/MCP-friendly account intent card (~60% fewer tokens)."""
    keys = (
        "schema_version",
        "account_name",
        "domain",
        "lead_grade",
        "composite_intent_score",
        "intent_score_breakdown",
        "compound_triggers_summary",
        "why_now_summary",
        "unified_tech_summary",
        "ats_provider",
        "total_open_roles",
        "executive_roles",
        "funding_amount_sold_usd",
        "funding_filing_date",
        "primary_executive_name",
        "primary_executive_linkedin_search",
        "email_provider",
        "security_score",
        "evidence_summary",
        "change_status",
        "has_changes",
        "diff_summary",
    )
    return {k: profile[k] for k in keys if k in profile}


def enrich_account_by_domain(raw_domain: str, opts: FusionOptions) -> dict[str, Any]:
    """Run all 3 pillars concurrently for one target domain in `account_list` mode."""
    dom = domain_engine.normalize_domain(raw_domain)
    if not dom:
        return build_fused_profile(account_name=raw_domain, domain="", domain_data=None, ats_data=None, sec_data=None)

    brand_guess = dom.split(".")[0]
    dom_opts = domain_engine.AnalysisOptions(timeout_seconds=opts.timeout_seconds)
    ats_opts = ats_engine.AtsOptions(output_mode="company_summary", timeout_seconds=max(10.0, opts.timeout_seconds))

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_dom = pool.submit(domain_engine.analyze_domain, dom, dom_opts)
        f_ats = pool.submit(ats_engine.analyze_company, dom, ats_opts)
        f_sec = pool.submit(lookup_company_recent_sec_funding, brand_guess, min(6.0, opts.timeout_seconds)) if opts.check_sec_funding else None

        dom_data = f_dom.result()
        ats_rows = f_ats.result()
        ats_data = ats_rows[0] if ats_rows else None
        sec_data = f_sec.result() if f_sec else None

    account_name = (
        (sec_data or {}).get("company_name")
        or (dom_data.get("page_title", "").split("|")[0].split("—")[0].split("–")[0].strip()[:60] if dom_data else "")
        or brand_guess.title()
    )
    return build_fused_profile(
        account_name=account_name,
        domain=dom,
        domain_data=dom_data,
        ats_data=ats_data,
        sec_data=sec_data,
    )


def enrich_funded_startup_record(sec_record: dict[str, Any], opts: FusionOptions) -> dict[str, Any]:
    """Enrich a verified SEC Form D startup whose domain resolved with high/medium confidence."""
    resolved_dom = str(sec_record.get("resolved_domain") or "").strip()
    conf = str(sec_record.get("domain_match_confidence") or "unresolved")

    dom_data = None
    ats_data = None
    if resolved_dom and conf in ("high", "medium"):
        dom_opts = domain_engine.AnalysisOptions(timeout_seconds=opts.timeout_seconds)
        ats_opts = ats_engine.AtsOptions(output_mode="company_summary", timeout_seconds=max(10.0, opts.timeout_seconds))
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_dom = pool.submit(domain_engine.analyze_domain, resolved_dom, dom_opts)
            f_ats = pool.submit(ats_engine.analyze_company, resolved_dom, ats_opts)
            dom_data = f_dom.result()
            ats_rows = f_ats.result()
            ats_data = ats_rows[0] if ats_rows else None

    return build_fused_profile(
        account_name=str(sec_record.get("company_name") or ""),
        domain=resolved_dom,
        domain_data=dom_data,
        ats_data=ats_data,
        sec_data=sec_record,
    )
