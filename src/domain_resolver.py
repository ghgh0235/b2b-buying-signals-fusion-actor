"""Precision-First Multi-Signal Startup Domain Resolver for SEC Form D Issuers (v4.0).

Solves the #1 missing field in SEC Form D filings (official company website domain) with
zero paid API keys, strict SSRF protection, and a 6-second hard deadline per filing:
  1. Smart repeated legal/holding suffix stripping + generic single-word collision guard
  2. Ultra-fast concurrent DNS-over-HTTPS (A, NS, MX) pre-filter rejecting dead & parked domains
  3. Bounded HTTP GET (max 2 surviving candidates) with parked/for-sale & WAF 403 rejection
  4. Transparent evidence-based scoring (brand title/JSON-LD, SEC city/state/phone, executive name,
     industry copy alignment, corporate MX, and positive-only RDAP year bonus)
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import gzip
import html as html_lib
import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
DOH_ENDPOINTS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
ALLOWED_PORTS = frozenset({None, 80, 443})
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")

TRAILING_NOISE_RE = re.compile(
    r"(?:,|\s)+\b(?:inc\.?|incorporated|llc|l\.l\.c\.?|corp\.?|corporation|ltd\.?|limited|"
    r"co\.?|company|pbc|lp|l\.p\.?|llp|pllc|holdings?|group|opco|global|international|usa|us|delaware|de)\s*$",
    re.I,
)
DESCRIPTOR_SUFFIX_RE = re.compile(
    r"\s+\b(?:technologies|technology|tech|labs?|systems?|solutions?|software|therapeutics|biosciences|"
    r"biotech|biopharma|pharmaceuticals|analytics|robotics|health|healthcare|medical|financial|finance|"
    r"capital|ventures|studios?|media|networks?|platforms?|interactive|services|enterprises|ai)\s*$",
    re.I,
)

GENERIC_SINGLE_WORDS = frozenset(
    {
        "core", "spark", "nova", "apex", "prime", "alpha", "delta", "atlas", "summit", "vertex",
        "nexus", "bridge", "canvas", "pulse", "one", "next", "aura", "terra", "luna", "echo",
        "forge", "quest", "vector", "orbit", "fusion", "vision", "cloud", "data", "health",
        "digital", "smart", "blue", "green", "gold", "silver", "first", "united", "national",
        "american", "pacific", "atlantic", "horizon", "beacon", "catalyst", "clarity", "momentum",
        "meridian", "pinnacle", "vanguard", "kinetic", "quantum", "origin", "matrix", "signal",
        "foundry", "studio", "works", "labs", "tech", "bio", "ai", "omni", "omnibus", "zenith",
        "axis", "arc", "edge", "flow", "grid", "link", "mesh", "node", "peak", "rise", "scale",
        "shift", "wave", "zero", "base", "bold", "bright", "clear", "open", "true", "pure",
    }
)

PARKED_NS_RE = re.compile(
    r"sedoparking\.com|parkingcrew\.net|bodis\.com|dan\.com|afternic\.com|above\.com|cashparking|undeveloped\.com",
    re.I,
)
PARKED_HOST_RE = re.compile(
    r"(?:^|\.)(?:sedo\.com|dan\.com|afternic\.com|hugedomains\.com|bodis\.com|atom\.com|brandbucket\.com|parkingcrew\.net)$",
    re.I,
)
PARKED_HTML_RE = re.compile(
    r"this domain (?:is )?for sale|buy this domain|inquire about this domain|domain has expired|"
    r"parked free, courtesy of|get this domain|make an offer on this domain|account suspended|"
    r"welcome to nginx|deployment_not_found|pageok|godaddy\.com/forsale|sedo\.com/search|"
    r"dan\.com/buy-domain|afternic\.com/forsale|hugedomains\.com/domain_profile",
    re.I,
)
WAF_CHALLENGE_RE = re.compile(
    r"just a moment\.\.\.|checking your browser before accessing|cf-browser-verification|attention required! \| cloudflare",
    re.I,
)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
OG_SITE_RE = re.compile(
    r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)["\']|'
    r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:site_name["\']',
    re.I,
)
HTML_LANG_RE = re.compile(r'<html[^>]+lang=["\']([a-z]{2})(?:-[a-z0-9]+)?["\']', re.I)
NON_EN_LANGS = frozenset({"zh", "ja", "ko", "ru", "de", "fr", "es", "pt", "it", "tr", "vi", "th", "ar", "pl"})
TAG_STRIP_RE = re.compile(r"<[^>]+>")
SCRIPT_STYLE_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)

CORPORATE_MX_PATTERNS: list[tuple[str, str]] = [
    (r"aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com", "Google Workspace"),
    (r"mail\.protection\.outlook\.com|olc\.protection\.outlook\.com", "Microsoft 365"),
    (r"protonmail\.ch|mailsec\.protonmail\.ch", "Proton Mail"),
    (r"messagingengine\.com", "Fastmail"),
    (r"pphosted\.com", "Proofpoint"),
    (r"mimecast\.com", "Mimecast"),
    (r"zoho\.com|zoho\.eu", "Zoho Mail"),
]

US_STATE_NAMES: dict[str, str] = {
    "AL": "alabama", "AK": "alaska", "AZ": "arizona", "AR": "arkansas", "CA": "california",
    "CO": "colorado", "CT": "connecticut", "DE": "delaware", "FL": "florida", "GA": "georgia",
    "HI": "hawaii", "ID": "idaho", "IL": "illinois", "IN": "indiana", "IA": "iowa",
    "KS": "kansas", "KY": "kentucky", "LA": "louisiana", "ME": "maine", "MD": "maryland",
    "MA": "massachusetts", "MI": "michigan", "MN": "minnesota", "MS": "mississippi", "MO": "missouri",
    "MT": "montana", "NE": "nebraska", "NV": "nevada", "NH": "new hampshire", "NJ": "new jersey",
    "NM": "new mexico", "NY": "new york", "NC": "north carolina", "ND": "north dakota", "OH": "ohio",
    "OK": "oklahoma", "OR": "oregon", "PA": "pennsylvania", "RI": "rhode island", "SC": "south carolina",
    "SD": "south dakota", "TN": "tennessee", "TX": "texas", "UT": "utah", "VT": "vermont",
    "VA": "virginia", "WA": "washington", "WV": "west virginia", "WI": "wisconsin", "WY": "wyoming",
    "DC": "washington dc",
}

INDUSTRY_KEYWORDS: list[tuple[tuple[str, ...], re.Pattern[str]]] = [
    (
        ("technology", "computer", "telecommunications"),
        re.compile(r"\b(software|platform|ai|api|cloud|data|saas|analytics|automation|developer|enterprise|robotics|agent|model|infrastructure)\b", re.I),
    ),
    (
        ("biotechnology", "health", "pharmaceuticals"),
        re.compile(r"\b(therapeutics|clinical|biotech|pharma|patient|health|medical|diagnostics|genomics|oncology|care|drug|trial)\b", re.I),
    ),
    (
        ("energy", "oil", "electric", "environmental"),
        re.compile(r"\b(energy|solar|battery|grid|climate|carbon|power|clean|renewable|storage|electric)\b", re.I),
    ),
    (
        ("banking", "financial", "insurance", "investing"),
        re.compile(r"\b(fintech|payments|banking|credit|treasury|lending|wealth|insurance|compliance|underwriting|financial)\b", re.I),
    ),
    (
        ("manufacturing", "commercial", "retail", "agriculture"),
        re.compile(r"\b(manufacturing|supply chain|logistics|industrial|hardware|commerce|retail|operations|factory|fleet)\b", re.I),
    ),
]


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not ip.is_global


def _validate_public_host(host: str, port: int | None = None) -> tuple[bool, str | None]:
    h = (host or "").strip().lower().strip(".")
    if not h:
        return False, "Empty host"
    if port not in ALLOWED_PORTS:
        return False, f"Blocked port {port}"
    if h == "localhost" or any(h.endswith(s) for s in BLOCKED_HOST_SUFFIXES):
        return False, f"Blocked local host {h}"
    try:
        ipaddress.ip_address(h.strip("[]"))
        return (False, f"Non-public IP {h}") if _is_non_public_ip(h) else (True, None)
    except ValueError:
        pass
    try:
        for info in socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP):
            if _is_non_public_ip(info[4][0]):
                return False, f"Resolves to non-public IP {info[4][0]}"
    except socket.gaierror:
        pass
    except Exception as exc:
        return False, str(exc)[:80]
    return True, None


class _SafeResolverRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            raise urllib.error.URLError("Blocked redirect scheme")
        ok, reason = _validate_public_host(parsed.hostname or "", parsed.port)
        if not ok:
            raise urllib.error.URLError(f"SSRF redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def clean_company_brand(company_name: str) -> tuple[str, str, bool]:
    """Strip legal/holding suffixes repeatedly.

    Returns: (brand_display, compact_slug, is_generic_single_word)
    """
    text = re.sub(r"\([^)]*\)", " ", (company_name or "").strip())
    text = re.sub(r"\s+", " ", text).strip(" ,.-")
    # Repeatedly peel off legal & holding suffixes (e.g. "Acme Holdings, Inc." -> "Acme")
    for _ in range(4):
        updated = TRAILING_NOISE_RE.sub("", text).strip(" ,.-")
        if updated == text or len(updated) < 2:
            break
        text = updated

    words = [w for w in re.findall(r"[a-zA-Z0-9]+", text.lower()) if w]
    compact = "".join(words)
    is_generic = len(words) == 1 and words[0] in GENERIC_SINGLE_WORDS
    return text, compact, is_generic


def generate_candidate_domains(company_name: str, industry_group: str = "") -> list[str]:
    """Generate up to 5 high-precision candidate domains for a startup entity name."""
    raw = (company_name or "").strip()
    if not raw or re.match(r"^\d+\s+", raw):
        return []

    brand_display, full_slug, is_generic = clean_company_brand(raw)
    if len(full_slug) < 3 or full_slug.isdigit():
        return []

    ind_l = (industry_group or "").lower()
    words = [w for w in re.findall(r"[a-zA-Z0-9]+", brand_display.lower()) if w]
    candidates: list[str] = []

    def _add(dom: str) -> None:
        d = dom.lower().strip(".")
        if d and d not in candidates and len(d.split(".")[0]) >= 3:
            candidates.append(d)

    # Check if brand ends with "ai" (e.g., "Nova Robotics AI" -> novarobotics.ai first!)
    ends_with_ai = len(words) >= 2 and words[-1] == "ai"
    stem_no_ai = "".join(words[:-1]) if ends_with_ai else ""

    # Shortened brand stem (peel off descriptor like "Analytics", "Therapeutics", "Labs")
    short_brand = DESCRIPTOR_SUFFIX_RE.sub("", brand_display).strip(" ,.-")
    short_words = [w for w in re.findall(r"[a-zA-Z0-9]+", short_brand.lower()) if w]
    short_slug = "".join(short_words)
    short_is_generic = len(short_words) == 1 and short_words[0] in GENERIC_SINGLE_WORDS

    is_tech = any(k in ind_l for k in ("technology", "computer", "telecommunications")) or ends_with_ai
    is_bio = any(k in ind_l for k in ("biotechnology", "health", "pharmaceutical"))

    if is_generic:
        # Never blindly guess bare `{generic_word}.com` — high collision with 1990s corps/squatters!
        if is_tech:
            _add(f"{full_slug}.ai")
            _add(f"{full_slug}hq.com")
            _add(f"{full_slug}.io")
        elif is_bio:
            _add(f"{full_slug}bio.com")
            _add(f"{full_slug}tx.com")
            _add(f"{full_slug}.bio")
        else:
            _add(f"{full_slug}hq.com")
            _add(f"{full_slug}.co")
            _add(f"{full_slug}.io")
        return candidates[:5]

    if ends_with_ai and len(stem_no_ai) >= 3:
        _add(f"{stem_no_ai}.ai")
        _add(f"{full_slug}.com")
        if not (len(words[:-1]) == 1 and words[0] in GENERIC_SINGLE_WORDS):
            _add(f"{stem_no_ai}.com")
        _add(f"{stem_no_ai}.io")
    elif is_bio:
        _add(f"{full_slug}.com")
        if short_slug and short_slug != full_slug and len(short_slug) >= 4:
            _add(f"{short_slug}bio.com")
            _add(f"{short_slug}tx.com")
            if not short_is_generic:
                _add(f"{short_slug}.com")
        _add(f"{full_slug}.bio")
    elif is_tech:
        _add(f"{full_slug}.com")
        _add(f"{full_slug}.ai")
        _add(f"{full_slug}.io")
        if short_slug and short_slug != full_slug and len(short_slug) >= 4 and not short_is_generic:
            _add(f"{short_slug}.ai")
            _add(f"{short_slug}.com")
        _add(f"{full_slug}.co")
    else:
        _add(f"{full_slug}.com")
        _add(f"{full_slug}.co")
        _add(f"{full_slug}.io")
        if short_slug and short_slug != full_slug and len(short_slug) >= 4 and not short_is_generic:
            _add(f"{short_slug}.com")
        _add(f"{full_slug}.ai")

    return candidates[:5]


def _query_doh_fast(domain: str, rtype: str, timeout: float = 1.8) -> list[str]:
    qs = urllib.parse.urlencode({"name": domain, "type": rtype})
    for ep in DOH_ENDPOINTS:
        req = urllib.request.Request(
            f"{ep}?{qs}",
            headers={"Accept": "application/dns-json", "User-Agent": "SecDomainResolver/4.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(64_000).decode("utf-8", errors="replace"))
                if int(data.get("Status", 0)) != 0:
                    return []
                return [str(a.get("data", "")).strip().strip('"') for a in (data.get("Answer") or []) if a.get("data")]
        except Exception:
            continue
    return []


def _dns_prefilter_candidate(domain: str, timeout: float = 1.8) -> dict[str, Any]:
    """Fast DNS pre-check: rejects NXDOMAIN, non-public IPs, and parked nameservers."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_a = pool.submit(_query_doh_fast, domain, "A", timeout)
        f_ns = pool.submit(_query_doh_fast, domain, "NS", timeout)
        f_mx = pool.submit(_query_doh_fast, domain, "MX", timeout)
        a_recs = f_a.result()
        ns_recs = f_ns.result()
        mx_recs = f_mx.result()

    if not a_recs:
        return {"domain": domain, "alive": False, "reason": "nxdomain_or_no_a"}
    for ip_s in a_recs:
        if _is_non_public_ip(ip_s):
            return {"domain": domain, "alive": False, "reason": "non_public_ip"}

    ns_blob = " ".join(ns_recs).lower()
    if PARKED_NS_RE.search(ns_blob):
        return {"domain": domain, "alive": False, "reason": "parked_ns"}

    mx_blob = " ".join(mx_recs).lower()
    email_hint = ""
    for pat, label in CORPORATE_MX_PATTERNS:
        if re.search(pat, mx_blob, re.I):
            email_hint = label
            break

    return {
        "domain": domain,
        "alive": True,
        "has_mx": bool(mx_recs),
        "email_provider_hint": email_hint,
    }


def _fetch_page_safe(url: str, timeout: float = 3.2, max_bytes: int = 120_000) -> tuple[int | None, str, str]:
    parsed = urllib.parse.urlparse(url)
    ok, _ = _validate_public_host(parsed.hostname or "", parsed.port)
    if not ok:
        return None, url, ""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, identity",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_SafeResolverRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            if "gzip" in (resp.headers.get("Content-Encoding") or "").lower() and raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)[:max_bytes]
                except Exception:
                    pass
            return resp.status, resp.geturl(), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        try:
            body = err.read(32_000).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return err.code, getattr(err, "url", url), body
    except Exception:
        return None, url, ""


def _lookup_rdap_created_year(domain: str, timeout: float = 2.0) -> int | None:
    qdom = urllib.parse.quote(domain)
    ep = f"https://rdap.verisign.com/com/v1/domain/{qdom}" if domain.endswith(".com") else f"https://rdap.org/domain/{qdom}"
    req = urllib.request.Request(ep, headers={"Accept": "application/rdap+json, application/json", "User-Agent": "SecDomainResolver/4.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(150_000).decode("utf-8", errors="replace"))
            for ev in data.get("events") or []:
                if isinstance(ev, dict) and str(ev.get("eventAction") or "").lower() == "registration":
                    dstr = str(ev.get("eventDate") or "")
                    if len(dstr) >= 4 and dstr[:4].isdigit():
                        return int(dstr[:4])
    except Exception:
        pass
    return None


def _score_candidate_page(
    *,
    domain: str,
    final_url: str,
    status: int | None,
    html_body: str,
    dns_meta: dict[str, Any],
    brand_display: str,
    brand_slug: str,
    is_generic_brand: bool,
    record: dict[str, Any],
    deadline: float,
) -> dict[str, Any]:
    """Score one live HTTP candidate against SEC Form D filing facts (0-100)."""
    if status is None or status >= 400:
        if status in (403, 429, 503) or WAF_CHALLENGE_RE.search(html_body[:15_000]):
            return {"domain": domain, "score": 0, "waf_blocked": True, "signals": ["waf_blocked"]}
        return {"domain": domain, "score": 0, "waf_blocked": False, "signals": [f"http_{status}"]}

    final_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
    if final_host.startswith("www."):
        final_host = final_host[4:]

    # Hard-reject parked / for-sale domains
    if PARKED_HOST_RE.search(final_host) or PARKED_HTML_RE.search(html_body[:60_000]):
        return {"domain": domain, "score": 0, "waf_blocked": False, "signals": ["hard_reject_parked"]}
    if WAF_CHALLENGE_RE.search(html_body[:15_000]):
        return {"domain": domain, "score": 0, "waf_blocked": True, "signals": ["waf_blocked"]}

    title_m = TITLE_RE.search(html_body[:30_000])
    title = re.sub(r"\s+", " ", html_lib.unescape(title_m.group(1))).strip() if title_m else ""
    og_m = OG_SITE_RE.search(html_body[:30_000])
    og_site = html_lib.unescape((og_m.group(1) or og_m.group(2) or "") if og_m else "").strip()
    visible_text = re.sub(r"\s+", " ", html_lib.unescape(TAG_STRIP_RE.sub(" ", SCRIPT_STYLE_RE.sub(" ", html_body[:90_000])))).strip()
    visible_lower = visible_text.lower()
    head_brand_space = f"{title} {og_site}".lower()

    score = 0
    signals: list[str] = []

    # 1. Brand / Entity name alignment in <title>, og:site_name, or visible text
    brand_words = [w for w in re.findall(r"[a-zA-Z0-9]+", brand_display.lower()) if len(w) >= 2]
    brand_phrase = " ".join(brand_words)
    compact_head = re.sub(r"[^a-z0-9]+", "", head_brand_space)
    compact_visible = re.sub(r"[^a-z0-9]+", "", visible_lower[:25_000])

    strong_brand_hit = bool(
        (brand_phrase and brand_phrase in head_brand_space)
        or (len(brand_slug) >= 5 and brand_slug in compact_head)
    )
    partial_brand_hit = bool(
        (brand_words and all(re.search(rf"\b{re.escape(w)}\b", visible_lower) for w in brand_words[:2]))
        or (len(brand_slug) >= 5 and brand_slug in compact_visible)
    )

    if strong_brand_hit:
        pts = 15 if is_generic_brand else 40
        score += pts
        signals.append(f"brand_title_match(+{pts}): '{title[:55]}'")
    elif partial_brand_hit:
        pts = 10 if is_generic_brand else 25
        score += pts
        signals.append(f"brand_body_match(+{pts})")
    else:
        # No brand match at all on the website -> very unlikely to be the right company
        return {"domain": domain, "score": 0, "waf_blocked": False, "signals": ["no_brand_match"]}

    # Language check for US SEC companies
    lang_m = HTML_LANG_RE.search(html_body[:4000])
    if lang_m and lang_m.group(1).lower() in NON_EN_LANGS:
        score -= 30
        signals.append(f"non_en_lang_penalty(-30): {lang_m.group(1)}")

    # Redirect drift check (e.g. brand.com redirects to unrelatedbigcorp.com)
    final_stem = final_host.split(".")[0] if final_host else ""
    if final_stem and brand_words and (brand_words[0] not in final_stem and final_stem not in brand_slug):
        score -= 20
        signals.append(f"redirect_domain_drift(-20): {final_host}")

    # 2. Exact SEC 10-digit phone match (near-100% proof)
    sec_phone_digits = re.sub(r"\D+", "", str(record.get("phone") or ""))
    if len(sec_phone_digits) == 11 and sec_phone_digits.startswith("1"):
        sec_phone_digits = sec_phone_digits[1:]
    if len(sec_phone_digits) == 10:
        page_digits = re.sub(r"\D+", "", visible_text)
        if sec_phone_digits in page_digits:
            score += 40
            signals.append("sec_phone_match(+40)")

    # 3. SEC City / State / Zip corroboration
    sec_city = str(record.get("city") or "").strip().lower()
    sec_state = str(record.get("state") or "").strip().upper()
    sec_zip = str(record.get("zip_code") or "").strip()[:5]
    state_name = US_STATE_NAMES.get(sec_state, "")
    loc_matched = False
    if sec_city and len(sec_city) >= 4 and re.search(rf"\b{re.escape(sec_city)}\b", visible_lower):
        score += 20
        signals.append(f"sec_city_match(+20): {sec_city.title()}")
        loc_matched = True
    elif state_name and sec_zip and len(sec_zip) == 5 and sec_zip in visible_text:
        score += 20
        signals.append(f"sec_zip_match(+20): {sec_zip}")
        loc_matched = True
    elif state_name and re.search(rf"\b{re.escape(state_name)}\b", visible_lower):
        score += 10
        signals.append(f"sec_state_match(+10): {sec_state}")
        loc_matched = True

    # 4. SEC Executive full name match (homepage first, then optional /about ONLY for borderline scores)
    exec_names: list[str] = []
    if record.get("primary_executive_name"):
        exec_names.append(str(record["primary_executive_name"]).strip())
    for part in str(record.get("executives_summary") or "").split("|"):
        nm = part.split("(")[0].strip()
        if nm and nm not in exec_names:
            exec_names.append(nm)

    exec_matched = False
    for nm in exec_names[:4]:
        if len(nm.split()) >= 2 and re.search(rf"\b{re.escape(nm.lower())}\b", visible_lower):
            score += 30
            signals.append(f"sec_exec_match(+30): {nm}")
            exec_matched = True
            break

    # 5. SEC Industry keyword alignment
    ind_l = str(record.get("industry_group") or "").lower()
    for ind_keys, kw_re in INDUSTRY_KEYWORDS:
        if any(k in ind_l for k in ind_keys):
            if kw_re.search(visible_lower[:30_000]):
                score += 15
                signals.append(f"industry_match(+15): {record.get('industry_group')}")
            break

    # 6. Corporate MX email signal (already fetched in DNS pre-filter — zero extra latency!)
    if dns_meta.get("email_provider_hint"):
        score += 15
        signals.append(f"corporate_mx(+15): {dns_meta['email_provider_hint']}")
    elif dns_meta.get("has_mx"):
        score += 5
        signals.append("mx_present(+5)")

    # Optional borderline boost: check /about once ONLY if score is in [40..64] and deadline allows
    if not exec_matched and 40 <= score < 65 and (deadline - time.perf_counter()) > 1.8:
        st_ab, _, body_ab = _fetch_page_safe(f"https://{final_host or domain}/about", timeout=1.6, max_bytes=60_000)
        if st_ab == 200 and body_ab:
            ab_lower = re.sub(r"\s+", " ", html_lib.unescape(TAG_STRIP_RE.sub(" ", SCRIPT_STYLE_RE.sub(" ", body_ab)))).lower()
            for nm in exec_names[:4]:
                if len(nm.split()) >= 2 and re.search(rf"\b{re.escape(nm.lower())}\b", ab_lower):
                    score += 30
                    signals.append(f"sec_exec_about_match(+30): {nm}")
                    exec_matched = True
                    break
            if not loc_matched and sec_city and len(sec_city) >= 4 and re.search(rf"\b{re.escape(sec_city)}\b", ab_lower):
                score += 20
                signals.append(f"sec_city_about_match(+20): {sec_city.title()}")
                loc_matched = True

    # Optional positive-only RDAP year corroboration (NO negative penalty on aged purchased domains!)
    inc_yr = str(record.get("year_of_incorporation") or "").strip()
    if inc_yr.isdigit() and 45 <= score < 85 and (deadline - time.perf_counter()) > 1.6:
        rdap_yr = _lookup_rdap_created_year(final_host or domain, timeout=1.5)
        if rdap_yr and abs(rdap_yr - int(inc_yr)) <= 2:
            score += 15
            signals.append(f"rdap_year_match(+15): reg={rdap_yr} vs inc={inc_yr}")

    # Extra guard for generic 1-word brands: require at least one hard SEC fact (phone/city/exec)
    if is_generic_brand and not (exec_matched or loc_matched):
        score -= 25
        signals.append("generic_brand_uncorroborated(-25)")

    return {
        "domain": final_host or domain,
        "score": max(0, min(100, score)),
        "waf_blocked": False,
        "signals": signals,
        "email_provider_hint": dns_meta.get("email_provider_hint", ""),
    }


def resolve_startup_domain(record: dict[str, Any], *, max_seconds: float = 6.0) -> dict[str, Any]:
    """Resolve official startup domain for one verified operating SEC Form D record."""
    empty = {
        "resolved_domain": "",
        "domain_match_confidence": "unresolved",
        "domain_match_score": 0,
        "domain_match_signals": [],
        "domain_match_evidence": "",
        "candidate_waf_blocked": "",
        "email_provider_hint": "",
    }
    if not record.get("is_operating_startup"):
        return empty

    company_name = str(record.get("company_name") or "").strip()
    industry = str(record.get("industry_group") or "")
    candidates = generate_candidate_domains(company_name, industry)
    if not candidates:
        return empty

    deadline = time.perf_counter() + max_seconds
    brand_display, brand_slug, is_generic = clean_company_brand(company_name)

    # Phase A: Concurrent fast DoH pre-filter across up to 5 candidates (~0.3-1.8s)
    survivors: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(candidates)) as pool:
        futs = [pool.submit(_dns_prefilter_candidate, cand, 1.8) for cand in candidates]
        for fut in futs:
            res = fut.result()
            if res.get("alive"):
                survivors.append(res)

    if not survivors:
        return empty

    # Prioritize candidates with active corporate MX, preserving TLD preference order
    survivors.sort(key=lambda s: (1 if s.get("email_provider_hint") else 0, 1 if s.get("has_mx") else 0), reverse=True)
    top_survivors = survivors[:2]

    # Phase B: HTTP GET on top 2 surviving candidates concurrently
    remaining = max(1.5, min(3.2, deadline - time.perf_counter()))
    evaluated: list[dict[str, Any]] = []
    waf_candidates: list[str] = []

    def _eval_one(dns_meta: dict[str, Any]) -> dict[str, Any]:
        dom = dns_meta["domain"]
        st, final_url, body = _fetch_page_safe(f"https://{dom}", timeout=remaining)
        if st is None and (deadline - time.perf_counter()) > 1.2:
            st, final_url, body = _fetch_page_safe(f"https://www.{dom}", timeout=min(2.0, remaining))
        return _score_candidate_page(
            domain=dom,
            final_url=final_url,
            status=st,
            html_body=body,
            dns_meta=dns_meta,
            brand_display=brand_display,
            brand_slug=brand_slug,
            is_generic_brand=is_generic,
            record=record,
            deadline=deadline,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(top_survivors)) as pool:
        for ev in pool.map(_eval_one, top_survivors):
            if ev.get("waf_blocked"):
                waf_candidates.append(ev["domain"])
            evaluated.append(ev)

    best = max(evaluated, key=lambda e: int(e.get("score") or 0)) if evaluated else None
    if not best or int(best.get("score") or 0) < 60:
        if waf_candidates:
            empty["candidate_waf_blocked"] = waf_candidates[0]
            empty["domain_match_signals"] = [f"waf_blocked:{waf_candidates[0]}"]
            empty["domain_match_evidence"] = f"Candidate {waf_candidates[0]} returned WAF challenge (unverified)."
        return empty

    score = int(best["score"])
    confidence = "high" if score >= 80 else "medium"
    sigs = list(best.get("signals") or [])
    return {
        "resolved_domain": best["domain"],
        "domain_match_confidence": confidence,
        "domain_match_score": score,
        "domain_match_signals": sigs,
        "domain_match_evidence": " | ".join(sigs[:5]),
        "candidate_waf_blocked": "",
        "email_provider_hint": best.get("email_provider_hint") or "",
    }
