"""SEC EDGAR Form D Startup Funding, Historical Raise, Domain Resolution & Executive Signal Engine (v4.0).

Queries official US SEC EDGAR public APIs (`efts.sec.gov`, `www.sec.gov`, & `data.sec.gov`)
using only Python 3.12 standard library (`urllib`, `xml.etree.ElementTree`, `json`).
- Zero browsers, zero proxies, strict SEC Fair-Access throttling + 3-attempt 429 exponential backoff
- Paginated SEC EFTS search (fixes 100-item API cap) + pre-XML fund/state fast filtering
- Precision fund/SPV filter that preserves real FinTech, Commercial, and Security startups
- Official `data.sec.gov/submissions/CIK{cik10}.json` history separating new Form D raises vs D/A amendments
  with replication-lag correction
- Precision-first multi-signal official startup Domain Resolution (`domain_resolver.py`)
- Executive Officer prioritization + auto-generated LinkedIn search URLs + streaming generator
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Iterator

from src.domain_resolver import resolve_startup_domain

SCHEMA_VERSION = "4.0"
# SEC Fair-Access compliant User-Agent format: "CompanyOrPersonName contact@domain.com"
SEC_USER_AGENT = "JiyongDataResearch contact@jiyongdata.com"
ALLOWED_SEC_HOSTS = frozenset({"efts.sec.gov", "www.sec.gov", "data.sec.gov"})
ALLOWED_PORTS = frozenset({None, 80, 443})
LEGAL_SUFFIX_RE = re.compile(
    r"(?:,|\s)+\b(?:inc\.?|incorporated|llc|l\.l\.c\.?|corp\.?|corporation|ltd\.?|limited|co\.?|company|pbc|lp|l\.p\.?|holdings?)\s*$",
    re.I,
)

# Heuristic keywords indicating investment funds / SPVs / real estate syndicates (preserves OneTrust/TrustLayer/FinTech!)
FUND_ENTITY_NAME_RE = re.compile(
    r"\b(fund|spv|l\.?p\.?|capital partners|ventures|venture partners|syndicate|series of|feeder|"
    r"realty|properties|reit|investors?\s+llc|opportunity zone|partners\s+[ivx]+|"
    r"angel\s+list|angellist|special purpose|co-invest|coinvest|asset management|credit opportunities|"
    r"(?:living|family|investment|real\s+estate|statutory|charitable|revocable|irrevocable)\s+trust)\b",
    re.I,
)
POOLED_INDUSTRY_GROUPS = frozenset(
    {
        "pooled investment fund",
        "real estate",
        "reits and finance",
        "residential",
        "commercial real estate",
        "construction",
        "other real estate",
    }
)


@dataclass(frozen=True)
class FormDOptions:
    days_back: int = 7
    max_filings: int = 25
    query: str = ""
    exclude_pooled_funds: bool = True
    include_amendments: bool = False
    include_prior_history: bool = True
    resolve_domains: bool = True
    industry_filter: str = ""
    state_filter: str = ""
    min_amount_sold_usd: float = 0.0
    min_offering_usd: float = 0.0
    timeout_seconds: float = 12.0
    throttle_seconds: float = 0.16  # Keeps well under SEC's 10 req/s Fair-Access cap
    api_base_override: str | None = None  # For deterministic local mock testing only


class _SafeSecRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlparse(newurl)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or host not in ALLOWED_SEC_HOSTS or parsed.port not in ALLOWED_PORTS:
            raise urllib.error.URLError(f"Blocked non-SEC redirect host: {host}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _sec_get(url: str, timeout: float = 12.0, allow_loopback: bool = False) -> tuple[int | None, bytes, str | None]:
    """Fetch strictly from allowlisted SEC EDGAR hosts with 3-attempt 429 exponential backoff."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https"):
        return None, b"", f"Blocked scheme: {parsed.scheme}"
    if not allow_loopback:
        if parsed.port not in ALLOWED_PORTS:
            return None, b"", f"Blocked non-standard port: {parsed.port}"
        if host not in ALLOWED_SEC_HOSTS:
            return None, b"", f"Blocked non-SEC host: {host}"

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": SEC_USER_AGENT,
            "Accept": "application/json, application/xml, text/xml;q=0.9, */*;q=0.8",
            "Accept-Encoding": "identity",
        },
        method="GET",
    )
    backoff_delays = (1.5, 4.0, 8.0)
    for attempt in range(3):
        try:
            if allow_loopback and host in ("127.0.0.1", "localhost", "::1"):
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            else:
                opener = urllib.request.build_opener(_SafeSecRedirectHandler())
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read(2_500_000), None
        except urllib.error.HTTPError as err:
            if err.code == 429 and attempt < 2:
                retry_hdr = err.headers.get("Retry-After") if err.headers else None
                wait_s = backoff_delays[attempt]
                if retry_hdr and retry_hdr.strip().isdigit():
                    wait_s = min(15.0, max(1.0, float(retry_hdr.strip())))
                time.sleep(wait_s)
                continue
            return err.code, b"", f"HTTP {err.code}"
        except Exception as exc:
            return None, b"", str(exc)[:140]
    return None, b"", "Max retries exceeded"


def _xml_text(elem: ET.Element | None, path: str, default: str = "") -> str:
    if elem is None:
        return default
    node = elem.find(path)
    if node is None or node.text is None:
        return default
    return re.sub(r"\s+", " ", node.text).strip()


def _parse_float(val: str) -> float | None:
    cleaned = (val or "").strip().replace(",", "").replace("$", "")
    if not cleaned or cleaned.lower() in ("indefinite", "none", "n/a"):
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _parse_int(val: str) -> int | None:
    f = _parse_float(val)
    return int(round(f)) if f is not None else None


def is_likely_fund_or_spv(entity_name: str, industry_group: str, is_pooled_flag: bool) -> bool:
    """Detect whether a Form D filing represents a pooled fund / SPV / real estate syndicate."""
    if is_pooled_flag:
        return True
    if industry_group.strip().lower() in POOLED_INDUSTRY_GROUPS:
        return True
    if FUND_ENTITY_NAME_RE.search(entity_name or ""):
        return True
    return False


def compute_funding_signal_score(
    *,
    is_fund_or_spv: bool,
    is_amendment: bool,
    amount_sold_usd: float | None,
    total_offering_usd: float | None,
    has_equity: bool,
    year_of_inc: str,
    industry_group: str,
) -> int:
    """Compute transparent 0-100 B2B Startup Buying-Intent Score for a Form D filing."""
    if is_fund_or_spv:
        return 10

    score = 20
    if not is_amendment:
        score += 15
    if has_equity:
        score += 15

    capital = amount_sold_usd if (amount_sold_usd and amount_sold_usd > 0) else (total_offering_usd or 0.0)
    if 1_000_000 <= capital <= 100_000_000:
        score += 25
    elif capital >= 250_000:
        score += 16
    elif capital > 0:
        score += 8

    ind_l = industry_group.lower()
    if any(k in ind_l for k in ("technology", "computer", "biotechnology", "health", "telecommunications", "commercial", "banking", "financial")):
        score += 15

    curr_year = dt.datetime.now(dt.timezone.utc).year
    if year_of_inc.isdigit() and (curr_year - int(year_of_inc)) <= 6:
        score += 10

    return min(100, score)


def build_linkedin_search_url(executive_name: str, company_name: str) -> str:
    """Build a ready-to-click LinkedIn people search URL for the primary executive."""
    name = (executive_name or "").strip()
    if not name:
        return ""
    clean_company = (company_name or "").strip()
    for _ in range(3):
        updated = LEGAL_SUFFIX_RE.sub("", clean_company).strip(" ,.-")
        if updated == clean_company:
            break
        clean_company = updated
    query = f"{name} {clean_company}".strip()
    return f"https://www.linkedin.com/search/results/people/?keywords={urllib.parse.quote_plus(query)}"


def fetch_cik_form_d_history(
    cik10: str,
    *,
    current_accession_number: str = "",
    is_amendment: bool = False,
    fallback_filing_date: str = "",
    timeout: float = 12.0,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Query SEC `data.sec.gov/submissions/CIK{cik10}.json`, separating new Form D raises vs D/A amendments
    and correcting same-day SEC index replication lag.
    """
    clean_cik = re.sub(r"\D+", "", cik10 or "").zfill(10)
    if not clean_cik or clean_cik == "0000000000":
        return {}

    url = f"https://data.sec.gov/submissions/CIK{clean_cik}.json"
    status, raw_bytes, _ = _sec_get(url, timeout=timeout, allow_loopback=allow_loopback)
    if status != 200 or not raw_bytes:
        return {}

    try:
        payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return {}

    recent = (payload.get("filings") or {}).get("recent") or {}
    forms = recent.get("form") or []
    dates = recent.get("filingDate") or []
    accessions = [str(a or "").strip() for a in (recent.get("accessionNumber") or [])]

    new_d_count = 0
    amend_da_count = 0
    form_d_dates: list[str] = []
    seen_current = False
    curr_adsh = (current_accession_number or "").strip()

    for idx, form in enumerate(forms):
        f_up = str(form).upper()
        if f_up in ("D", "D/A"):
            if curr_adsh and idx < len(accessions) and accessions[idx] == curr_adsh:
                seen_current = True
            if f_up == "D":
                new_d_count += 1
            else:
                amend_da_count += 1
            d_str = str(dates[idx]) if idx < len(dates) and dates[idx] else ""
            if len(d_str) >= 10:
                form_d_dates.append(d_str)

    # Correct same-day SEC submissions replication lag so 2nd-time raisers aren't falsely marked first-time!
    if curr_adsh and not seen_current:
        if is_amendment:
            amend_da_count += 1
        else:
            new_d_count += 1
        if len(fallback_filing_date) >= 10:
            form_d_dates.append(fallback_filing_date)

    total_filings = max(1, new_d_count + amend_da_count)
    prior_new_raises = max(0, new_d_count - (0 if is_amendment else 1))
    prior_amendments = max(0, amend_da_count - (1 if is_amendment else 0))
    prior_total = max(0, total_filings - 1)
    first_ever = min(form_d_dates) if form_d_dates else (fallback_filing_date or None)
    is_first_time = (prior_new_raises == 0) and (not is_amendment)

    if is_first_time and prior_amendments == 0:
        stage_hint = "First-Time Raiser (Pre-Seed / Seed Signal)"
    elif is_amendment and prior_new_raises == 0:
        stage_hint = f"Amendment to Initial Raise ({amend_da_count} D/A)"
    elif prior_new_raises == 1:
        stage_hint = "2nd Distinct SEC Form D Raise (Follow-On / Series A+ Signal)"
    else:
        stage_hint = f"Repeat Raiser ({new_d_count} Form D Raises, {amend_da_count} Amendments)"

    return {
        "total_form_d_filings": total_filings,
        "prior_form_d_count": prior_total,
        "prior_new_form_d_count": prior_new_raises,
        "prior_amendment_count": prior_amendments,
        "is_first_time_raiser": is_first_time,
        "first_ever_form_d_date": first_ever,
        "funding_stage_hint": stage_hint,
    }


def parse_form_d_xml(
    xml_bytes: bytes,
    *,
    accession_number: str,
    filing_date: str,
    form_type: str,
    xml_url: str,
) -> dict[str, Any] | None:
    """Parse official SEC Form D `primary_doc.xml` into flat B2B startup intelligence JSON."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return None

    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]

    issuer = root.find("primaryIssuer")
    offering = root.find("offeringData")

    cik = _xml_text(issuer, "cik").zfill(10) if _xml_text(issuer, "cik") else ""
    entity_name = _xml_text(issuer, "entityName")
    entity_type = _xml_text(issuer, "entityType")
    jurisdiction = _xml_text(issuer, "jurisdictionOfInc")
    year_node = issuer.find("yearOfInc") if issuer is not None else None
    year_of_inc = ""
    if year_node is not None:
        if _xml_text(year_node, "value"):
            year_of_inc = _xml_text(year_node, "value")
        elif _xml_text(year_node, "overFiveYears").lower() == "true":
            year_of_inc = "Over 5 Years"
        elif _xml_text(year_node, "yetToBeFormed").lower() == "true":
            year_of_inc = "Yet to Be Formed"

    addr = issuer.find("issuerAddress") if issuer is not None else None
    street = _xml_text(addr, "street1")
    city = _xml_text(addr, "city")
    state = _xml_text(addr, "stateOrCountry")
    zip_code = _xml_text(addr, "zipCode")
    phone = _xml_text(issuer, "issuerPhoneNumber")

    ind_node = offering.find("industryGroup") if offering is not None else None
    industry_group = _xml_text(ind_node, "industryGroupType") or "Other"
    fund_info = ind_node.find("investmentFundInfo") if ind_node is not None else None
    fund_type = _xml_text(fund_info, "investmentFundType")
    is_pooled_flag = bool(fund_type) or industry_group.lower() == "pooled investment fund"

    sales = offering.find("offeringSalesAmounts") if offering is not None else None
    total_offering_usd = _parse_float(_xml_text(sales, "totalOfferingAmount"))
    amount_sold_usd = _parse_float(_xml_text(sales, "totalAmountSold"))
    remaining_usd = _parse_float(_xml_text(sales, "totalRemaining"))

    percent_sold = None
    if total_offering_usd and total_offering_usd > 0 and amount_sold_usd is not None:
        percent_sold = round(min(100.0, (amount_sold_usd / total_offering_usd) * 100.0), 1)

    min_inv = _parse_float(_xml_text(offering, "minimumInvestmentAccepted"))
    inv_node = offering.find("investors") if offering is not None else None
    investor_count = _parse_int(_xml_text(inv_node, "totalNumberAlreadyInvestors"))

    type_of_filing = offering.find("typeOfFiling") if offering is not None else None
    new_or_amend = type_of_filing.find("newOrAmendment") if type_of_filing is not None else None
    is_amendment = (
        form_type.upper() == "D/A"
        or _xml_text(new_or_amend, "isAmendment").lower() == "true"
    )
    first_sale_node = type_of_filing.find("dateOfFirstSale") if type_of_filing is not None else None
    yet_to_occur = _xml_text(first_sale_node, "yetToOccur").lower() == "true"
    first_sale_date = _xml_text(first_sale_node, "value") or ("Yet to occur" if yet_to_occur else "")

    sec_types_node = offering.find("typesOfSecuritiesOffered") if offering is not None else None
    securities_offered: list[str] = []
    if sec_types_node is not None:
        flag_map = [
            ("isEquityType", "Equity"),
            ("isDebtType", "Debt"),
            ("isOptionToAcquireType", "Option/Warrant"),
            ("isPooledInvestmentFundType", "Pooled Investment Fund"),
            ("isOtherType", "Other"),
        ]
        for xml_tag, label in flag_map:
            if _xml_text(sec_types_node, xml_tag).lower() == "true":
                securities_offered.append(label)
                if xml_tag == "isPooledInvestmentFundType":
                    is_pooled_flag = True

    exemp_node = offering.find("federalExemptionsExclusions") if offering is not None else None
    exemptions = [el.text.strip() for el in (exemp_node.findall("item") if exemp_node is not None else []) if el.text]

    # Related persons — prioritize Executive Officer (CEO/Founder) over outside VC Directors
    execs: list[dict[str, Any]] = []
    rel_list = root.find("relatedPersonsList")
    if rel_list is not None:
        for order_idx, person in enumerate(rel_list.findall("relatedPersonInfo")):
            p_name_node = person.find("relatedPersonName")
            first = _xml_text(p_name_node, "firstName")
            last = _xml_text(p_name_node, "lastName")
            full_name = f"{first} {last}".strip()
            rels = [
                el.text.strip()
                for el in (person.findall("relatedPersonRelationshipList/relationship") or [])
                if el.text
            ]
            rel_lower = " ".join(rels).lower()
            is_exec_officer = "executive officer" in rel_lower
            if full_name:
                execs.append(
                    {
                        "name": full_name,
                        "roles": ", ".join(rels),
                        "priority": 0 if is_exec_officer else 1,
                        "idx": order_idx,
                    }
                )
    execs.sort(key=lambda e: (e["priority"], e["idx"]))

    primary_exec_name = execs[0]["name"] if execs else ""
    primary_exec_role = execs[0]["roles"] if execs else ""
    primary_exec_linkedin = build_linkedin_search_url(primary_exec_name, entity_name)
    execs_summary = " | ".join(f"{e['name']} ({e['roles']})" if e["roles"] else e["name"] for e in execs[:6])

    is_fund = is_likely_fund_or_spv(entity_name, industry_group, is_pooled_flag)
    signal_score = compute_funding_signal_score(
        is_fund_or_spv=is_fund,
        is_amendment=is_amendment,
        amount_sold_usd=amount_sold_usd,
        total_offering_usd=total_offering_usd,
        has_equity="Equity" in securities_offered,
        year_of_inc=year_of_inc,
        industry_group=industry_group,
    )

    sec_viewer_url = (
        f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}&type=D"
        if cik
        else xml_url
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "company_name": entity_name,
        "cik": cik,
        "form_type": form_type,
        "is_amendment": is_amendment,
        "is_operating_startup": not is_fund,
        "funding_signal_score": signal_score,
        "is_first_time_raiser": None,
        "total_form_d_filings": None,
        "prior_form_d_count": None,
        "prior_new_form_d_count": None,
        "prior_amendment_count": None,
        "first_ever_form_d_date": None,
        "funding_stage_hint": "",
        "resolved_domain": "",
        "domain_match_confidence": "unresolved",
        "domain_match_score": 0,
        "domain_match_signals": [],
        "domain_match_evidence": "",
        "candidate_waf_blocked": "",
        "email_provider_hint": "",
        "filing_date": filing_date,
        "first_sale_date": first_sale_date,
        "first_sale_yet_to_occur": yet_to_occur,
        "industry_group": industry_group,
        "investment_fund_type": fund_type,
        "total_offering_usd": total_offering_usd,
        "amount_sold_usd": amount_sold_usd,
        "remaining_usd": remaining_usd,
        "percent_sold": percent_sold,
        "minimum_investment_usd": min_inv,
        "investor_count": investor_count,
        "securities_offered": ", ".join(securities_offered),
        "federal_exemptions": ", ".join(exemptions),
        "entity_type": entity_type,
        "jurisdiction": jurisdiction,
        "year_of_incorporation": year_of_inc,
        "primary_executive_name": primary_exec_name,
        "primary_executive_role": primary_exec_role,
        "primary_executive_linkedin_search": primary_exec_linkedin,
        "executives_summary": execs_summary,
        "city": city,
        "state": state,
        "zip_code": zip_code,
        "street_address": street,
        "phone": phone,
        "accession_number": accession_number,
        "sec_xml_url": xml_url,
        "sec_company_url": sec_viewer_url,
    }


def compact_sec_record(record: dict[str, Any]) -> dict[str, Any]:
    """Compact LLM/MCP-friendly projection (~60% fewer tokens while keeping key funding, domain & exec fields)."""
    keys = (
        "schema_version",
        "company_name",
        "resolved_domain",
        "domain_match_confidence",
        "domain_match_evidence",
        "email_provider_hint",
        "funding_signal_score",
        "is_first_time_raiser",
        "funding_stage_hint",
        "filing_date",
        "industry_group",
        "amount_sold_usd",
        "total_offering_usd",
        "percent_sold",
        "primary_executive_name",
        "primary_executive_role",
        "primary_executive_linkedin_search",
        "city",
        "state",
        "year_of_incorporation",
        "accession_number",
        "sec_xml_url",
    )
    return {k: record[k] for k in keys if k in record}


def search_recent_form_d_hits(opts: FormDOptions) -> list[dict[str, str]]:
    """Paginated SEC EDGAR EFTS search-index query (overcomes SEC's 100-item per-page cap) with fast pre-filtering."""
    allow_loopback = bool(opts.api_base_override)
    end_dt = dt.datetime.now(dt.timezone.utc).date()
    start_dt = end_dt - dt.timedelta(days=max(1, min(365, opts.days_back)))

    forms_param = "D,D/A" if opts.include_amendments else "D"
    st_filter = opts.state_filter.strip().upper()
    target_candidates = min(1500, max(40, opts.max_filings * (5 if opts.exclude_pooled_funds else 2)))
    page_size = 100
    max_pages = 1 if allow_loopback else min(15, max(1, (target_candidates + page_size - 1) // page_size))

    parsed_hits: list[dict[str, str]] = []
    seen_adsh: set[str] = set()

    for page_idx in range(max_pages):
        offset = page_idx * page_size
        if page_idx > 0 and opts.throttle_seconds > 0 and not allow_loopback:
            time.sleep(opts.throttle_seconds)

        params: dict[str, str] = {
            "forms": forms_param,
            "dateRange": "custom",
            "startdt": start_dt.isoformat(),
            "enddt": end_dt.isoformat(),
            "from": str(offset),
            "size": str(page_size),
        }
        if opts.query.strip():
            params["q"] = opts.query.strip()

        if opts.api_base_override:
            search_url = f"{opts.api_base_override.rstrip('/')}/search-index?{urllib.parse.urlencode(params)}"
        else:
            search_url = f"https://efts.sec.gov/LATEST/search-index?{urllib.parse.urlencode(params)}"

        status, raw_bytes, err = _sec_get(search_url, timeout=opts.timeout_seconds, allow_loopback=allow_loopback)
        if status != 200 or not raw_bytes:
            if page_idx == 0:
                raise RuntimeError(f"SEC EFTS search failed ({err or f'HTTP {status}'})")
            break

        payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        hits = (payload.get("hits") or {}).get("hits") or []
        if not hits:
            break

        for h in hits:
            src = h.get("_source") or {}
            adsh = str(src.get("adsh") or "").strip()
            if not adsh or adsh in seen_adsh:
                continue
            seen_adsh.add(adsh)

            # Fast pre-XML filtering using EFTS metadata (saves 3-5x XML downloads!)
            if opts.exclude_pooled_funds and not allow_loopback:
                disp_names = " ".join(str(x) for x in (src.get("display_names") or []))
                if disp_names and FUND_ENTITY_NAME_RE.search(disp_names):
                    continue
            if st_filter and not allow_loopback:
                biz_states = [str(s).upper() for s in (src.get("biz_states") or []) if s]
                if biz_states and st_filter not in biz_states:
                    continue

            ciks = src.get("ciks") or []
            cik_raw = str(ciks[0]) if ciks else ""
            cik_int = cik_raw.lstrip("0") or cik_raw
            file_date = str(src.get("file_date") or "")
            form_type = str(src.get("form") or "D")

            hit_id = str(h.get("_id") or "")
            doc_name = hit_id.split(":", 1)[1] if ":" in hit_id else "primary_doc.xml"
            if not doc_name.lower().endswith(".xml"):
                doc_name = "primary_doc.xml"

            adsh_clean = adsh.replace("-", "")
            if opts.api_base_override:
                xml_url = f"{opts.api_base_override.rstrip('/')}/archives/{cik_int}/{adsh_clean}/{doc_name}"
            else:
                xml_url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh_clean}/{doc_name}"

            parsed_hits.append(
                {
                    "accession_number": adsh,
                    "cik": cik_raw,
                    "filing_date": file_date,
                    "form_type": form_type,
                    "xml_url": xml_url,
                }
            )

        if len(hits) < page_size or len(parsed_hits) >= target_candidates:
            break

    return parsed_hits


def iter_form_d_filings(
    opts: FormDOptions | None = None,
    *,
    seen_accessions: set[str] | None = None,
) -> Iterator[dict[str, Any]]:
    """Stream verified SEC Form D startup records with CIK history and pipelined Domain Resolution."""
    cfg = opts or FormDOptions()
    allow_loopback = bool(cfg.api_base_override)
    hits = search_recent_form_d_hits(cfg)

    ind_filter = cfg.industry_filter.strip().lower()
    st_filter = cfg.state_filter.strip().upper()
    cik_history_cache: dict[str, dict[str, Any]] = {}
    domain_cache: dict[str, dict[str, Any]] = {}

    emitted = 0
    resolve_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8) if (cfg.resolve_domains and not allow_loopback) else None
    pending_batch: list[tuple[dict[str, Any], concurrent.futures.Future[dict[str, Any]] | None]] = []

    def _flush_pending() -> Iterator[dict[str, Any]]:
        nonlocal pending_batch
        for rec, fut in pending_batch:
            if fut is not None:
                try:
                    dom_res = fut.result(timeout=7.0)
                    rec.update(dom_res)
                    if rec.get("cik"):
                        domain_cache[rec["cik"]] = dom_res
                except Exception:
                    pass
            yield rec
        pending_batch = []

    try:
        for idx, hit in enumerate(hits):
            if emitted >= cfg.max_filings:
                break
            if seen_accessions and hit["accession_number"] in seen_accessions:
                continue
            if idx > 0 and cfg.throttle_seconds > 0 and not allow_loopback:
                time.sleep(cfg.throttle_seconds)

            status, xml_bytes, _ = _sec_get(hit["xml_url"], timeout=cfg.timeout_seconds, allow_loopback=allow_loopback)
            if status != 200 or not xml_bytes:
                continue

            record = parse_form_d_xml(
                xml_bytes,
                accession_number=hit["accession_number"],
                filing_date=hit["filing_date"],
                form_type=hit["form_type"],
                xml_url=hit["xml_url"],
            )
            if not record:
                continue

            if cfg.exclude_pooled_funds and not record["is_operating_startup"]:
                continue
            if ind_filter and ind_filter not in record["industry_group"].lower():
                continue
            if st_filter and record["state"].upper() != st_filter:
                continue
            if cfg.min_amount_sold_usd > 0 and (record["amount_sold_usd"] or 0.0) < cfg.min_amount_sold_usd:
                continue
            if cfg.min_offering_usd > 0 and (record["total_offering_usd"] or 0.0) < cfg.min_offering_usd:
                continue

            # Enrich verified startups with CIK Form D raise history via data.sec.gov/submissions
            if cfg.include_prior_history and not allow_loopback and record.get("cik"):
                cik_key = record["cik"]
                if cik_key not in cik_history_cache:
                    if cfg.throttle_seconds > 0:
                        time.sleep(cfg.throttle_seconds)
                    cik_history_cache[cik_key] = fetch_cik_form_d_history(
                        cik_key,
                        current_accession_number=record["accession_number"],
                        is_amendment=bool(record["is_amendment"]),
                        fallback_filing_date=record["filing_date"],
                        timeout=cfg.timeout_seconds,
                        allow_loopback=False,
                    )
                hist = cik_history_cache[cik_key]
                if hist:
                    record.update(hist)
                    if hist.get("is_first_time_raiser") and record["is_operating_startup"]:
                        record["funding_signal_score"] = min(100, int(record["funding_signal_score"]) + 5)

            # Pipeline domain resolution concurrently in micro-batches of 8 (keeps latency low + supports early budget stop!)
            fut = None
            if resolve_pool is not None and record["is_operating_startup"]:
                if record.get("cik") and record["cik"] in domain_cache:
                    record.update(domain_cache[record["cik"]])
                else:
                    fut = resolve_pool.submit(resolve_startup_domain, record)

            pending_batch.append((record, fut))
            emitted += 1
            if len(pending_batch) >= 8:
                yield from _flush_pending()

        if pending_batch:
            yield from _flush_pending()
    finally:
        if resolve_pool is not None:
            resolve_pool.shutdown(wait=False)


def extract_form_d_filings(
    opts: FormDOptions | None = None,
    *,
    seen_accessions: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Search recent SEC Form D filings, enrich history + domains, and return sorted flat JSON."""
    results = list(iter_form_d_filings(opts, seen_accessions=seen_accessions))
    results.sort(key=lambda r: (r["filing_date"], r["funding_signal_score"], r["amount_sold_usd"] or 0.0), reverse=True)
    return results
