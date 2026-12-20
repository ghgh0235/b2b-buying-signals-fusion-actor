"""Zero-dependency B2B Domain Tech Stack, DNS/Hidden SaaS, Security & AI-Readiness Engine.

Built purely on the Python 3.12 standard library (urllib, ssl, socket, concurrent.futures)
so execution overhead is near-zero (no headless browser / no residential proxies needed).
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
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = "4.0"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

EMAIL_MX_PATTERNS: list[tuple[str, str]] = [
    (r"aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com", "Google Workspace"),
    (r"mail\.protection\.outlook\.com|olc\.protection\.outlook\.com", "Microsoft 365"),
    (r"pphosted\.com", "Proofpoint"),
    (r"mimecast\.com", "Mimecast"),
    (r"zoho\.com|zoho\.eu", "Zoho Mail"),
    (r"protonmail\.ch|mailsec\.protonmail\.ch", "Proton Mail"),
    (r"messagingengine\.com", "Fastmail"),
    (r"amazonaws\.com", "Amazon WorkMail / SES"),
    (r"worksmobile\.com|naver\.com", "NAVER Works"),
    (r"kakao\.com|daum\.net", "Kakao Work / Daum"),
    (r"hiworks\.co\.kr", "Hiworks"),
    (r"barracudanetworks\.com", "Barracuda"),
    (r"yahoodns\.net", "Yahoo Mail"),
    (r"improvmx\.com", "ImprovMX"),
    (r"cloudflare\.net", "Cloudflare Email Routing"),
]

DNS_NS_PATTERNS: list[tuple[str, str]] = [
    (r"cloudflare\.com", "Cloudflare"),
    (r"awsdns-", "AWS Route 53"),
    (r"googledomains\.com|google\.com", "Google Cloud DNS"),
    (r"domaincontrol\.com", "GoDaddy"),
    (r"registrar-servers\.com|namecheaphosting\.com", "Namecheap"),
    (r"dnsone\.net|nsone\.net", "IBM NS1"),
    (r"azure-dns\.", "Azure DNS"),
    (r"vercel-dns\.com", "Vercel DNS"),
    (r"digitalocean\.com", "DigitalOcean"),
    (r"gabia\.co\.kr|gabia\.net", "Gabia"),
    (r"cafe24\.com", "Cafe24"),
    (r"dnspod\.net", "Tencent DNSPod"),
]

# Hidden SaaS detected via DNS TXT verification / SPF records (85+ B2B tools)
TXT_SAAS_PATTERNS: list[tuple[str, str]] = [
    # Email & Productivity Suites
    (r"google-site-verification=|include:_spf\.google\.com", "Google Workspace / Search Console"),
    (r"MS=ms\d+|include:spf\.protection\.outlook\.com", "Microsoft 365"),
    (r"zoho-verification=|include:zoho\.com", "Zoho"),
    (r"protonmail-verification=", "Proton Mail"),
    (r"fastmail|messagingengine\.com", "Fastmail"),
    # CRM, Marketing & Sales Engagement
    (r"hubspot-developer-verification=|include:\d+\.spf\d*\.hubspotemail\.net|hubspot", "HubSpot"),
    (r"salesforce|include:_spf\.salesforce\.com", "Salesforce"),
    (r"pardot\d*=|include:aspmx\.pardot\.com", "Salesforce Pardot"),
    (r"marketo|mktomail\.com", "Marketo"),
    (r"klaviyo", "Klaviyo"),
    (r"servers\.mcsv\.net|mandrillapp\.com", "Mailchimp / Mandrill"),
    (r"braze|appboy", "Braze"),
    (r"customer\.io|customeriomail", "Customer.io"),
    (r"brevo|sendinblue", "Brevo"),
    (r"activehosted\.com|activecampaign", "ActiveCampaign"),
    (r"convertkit|kit\.com", "Kit (ConvertKit)"),
    (r"iterable", "Iterable"),
    (r"outreach\.io|outreach-domain", "Outreach"),
    (r"salesloft", "Salesloft"),
    (r"apollo-domain-verification|apollo\.io", "Apollo.io"),
    (r"gong-verification|gong\.io", "Gong"),
    (r"drift-verification", "Drift"),
    # Transactional Email & Deliverability
    (r"sendgrid\.net", "SendGrid"),
    (r"mailgun\.org", "Mailgun"),
    (r"spf\.mtasv\.net|pm_bounces", "Postmark"),
    (r"amazonses\.com", "Amazon SES"),
    (r"resend\.com", "Resend"),
    (r"sparkpostmail\.com", "SparkPost"),
    (r"mailjet\.com", "Mailjet"),
    (r"pphosted\.com", "Proofpoint"),
    (r"mimecast\.com", "Mimecast"),
    (r"knowbe4", "KnowBe4"),
    # Customer Support
    (r"zendesk|include:mail\.zendesk\.com", "Zendesk"),
    (r"intercom|include:mail\.intercom\.io", "Intercom"),
    (r"freshdesk|freshworks", "Freshworks"),
    (r"frontapp\.com", "Front"),
    (r"helpscout\.net", "Help Scout"),
    # Collaboration, Design & HR
    (r"atlassian-domain-verification=", "Atlassian (Jira/Confluence)"),
    (r"slack-domain-verification=", "Slack"),
    (r"notion-domain-verification=", "Notion"),
    (r"miro-verification=", "Miro"),
    (r"figma-domain-verification=", "Figma"),
    (r"linear-domain-verification=", "Linear"),
    (r"zoom_verify|ZOOM_verify", "Zoom"),
    (r"docusign=", "DocuSign"),
    (r"dropbox-domain-verification=", "Dropbox"),
    (r"box-domain-verification=", "Box"),
    (r"canva-site-verification=", "Canva"),
    (r"asana-domain-verification=", "Asana"),
    (r"monday-domain-verification=", "Monday.com"),
    (r"airtable-verification=", "Airtable"),
    (r"loom-verification=", "Loom"),
    (r"clickup-verification=", "ClickUp"),
    (r"calendly", "Calendly"),
    (r"workday", "Workday"),
    (r"rippling", "Rippling"),
    (r"deel-domain-verification=", "Deel"),
    (r"bamboohr", "BambooHR"),
    (r"greenhouse-domain-verification|mg-spf\.greenhouse\.io", "Greenhouse"),
    (r"ashby-domain-verification", "Ashby"),
    # AI, Dev, Cloud, Data & Security
    (r"openai-domain-verification=", "OpenAI"),
    (r"anthropic-domain-verification=", "Anthropic"),
    (r"github-domain-verification|github-challenge", "GitHub"),
    (r"gitlab-pages-verification|gitlab-domain-verification", "GitLab"),
    (r"docker-verification=", "Docker"),
    (r"vercel-domain-verification=", "Vercel"),
    (r"netlify", "Netlify"),
    (r"datadog-domain-verification=", "Datadog"),
    (r"sentry-domain-verification=", "Sentry"),
    (r"snowflake", "Snowflake"),
    (r"databricks", "Databricks"),
    (r"twilio-domain-verification=", "Twilio"),
    (r"cloudflare-verify=", "Cloudflare"),
    (r"okta-verification|okta\.com", "Okta"),
    (r"1password-site-verification=", "1Password"),
    (r"vanta-domain-verification=", "Vanta"),
    (r"drata", "Drata"),
    (r"cisco-ci-domain-verification=|webex", "Cisco / Webex"),
    # Payments & Commerce
    (r"stripe-verification=", "Stripe"),
    (r"adyen-domain-verification=", "Adyen"),
    (r"paypal-domain-verification=", "PayPal"),
    (r"shopify-verification=", "Shopify"),
    # Ad & Platform Ownership
    (r"apple-domain-verification=", "Apple Business"),
    (r"facebook-domain-verification=", "Meta Business"),
    (r"tiktok-developers-site-verification=", "TikTok Business"),
    (r"pinterest-site-verification=", "Pinterest Business"),
    (r"naver-site-verification=", "NAVER"),
    (r"yandex-verification=", "Yandex"),
    (r"ahrefs-site-verification", "Ahrefs"),
]

# Web tech stack fingerprints from HTML + HTTP headers (150+ signatures across 11 categories)
WEB_TECH_PATTERNS: list[tuple[str, str, str]] = [
    # Frameworks & Build Tools
    ("Framework", "Next.js", r"__next_data__|/_next/static|x-powered-by:\s*next\.js"),
    ("Framework", "Nuxt", r"__nuxt__|/_nuxt/"),
    ("Framework", "Astro", r"astro-island|generator\"?\s+content=\"?astro"),
    ("Framework", "Remix", r"__remixcontext|__remixmanifest"),
    ("Framework", "Gatsby", r"___gatsby|generator\"?\s+content=\"?gatsby"),
    ("Framework", "React", r"react-dom|data-reactroot|__reactfiber"),
    ("Framework", "Vue.js", r"data-v-[a-f0-9]{6,}|vue\.runtime|__vue__"),
    ("Framework", "Svelte / SvelteKit", r"svelte-|__sveltekit"),
    ("Framework", "Angular", r"ng-version=|ng-app=|angular\.min\.js"),
    ("Framework", "HTMX", r"hx-get=|hx-post=|htmx\.org"),
    ("Framework", "Alpine.js", r"x-data=|alpinejs"),
    ("Framework", "Tailwind CSS", r"tailwindcss|--tw-ring-|--tw-translate-"),
    ("Framework", "Bootstrap", r"bootstrap\.min\.css|bootstrap\.bundle"),
    ("Framework", "Material UI (MUI)", r"muibutton|mui-style|@mui/"),
    ("Framework", "jQuery", r"jquery(?:\.min)?\.js"),
    ("Framework", "Three.js", r"three\.min\.js|three\.module\.js"),
    ("Framework", "GSAP", r"gsap\.min\.js|scrolltrigger"),
    ("Framework", "Vite", r"/@vite/client|vite-plugin"),
    # CMS, Site Builders & Docs Platforms
    ("CMS", "WordPress", r"/wp-content/|/wp-includes/|generator\"?\s+content=\"?wordpress"),
    ("CMS", "Webflow", r"assets-global\.website-files\.com|cdn\.prod\.website-files\.com|data-wf-site|data-wf-page|generator\"?\s+content=\"?webflow"),
    ("CMS", "Framer", r"framerusercontent\.com|generator\"?\s+content=\"?framer"),
    ("CMS", "Ghost", r"generator\"?\s+content=\"?ghost|ghost-portal"),
    ("CMS", "Wix", r"static\.wixstatic\.com|x-wix-request-id"),
    ("CMS", "Squarespace", r"static1\.squarespace\.com|assets\.squarespace\.com|x-servedby:\s*squarespace"),
    ("CMS", "Drupal", r"drupal\.settings|/sites/default/files/|x-generator:\s*drupal"),
    ("CMS", "Joomla", r"generator\"?\s+content=\"?joomla|/media/jui/"),
    ("CMS", "Contentful", r"ctfassets\.net|images\.ctfassets\.net"),
    ("CMS", "Sanity", r"cdn\.sanity\.io"),
    ("CMS", "Storyblok", r"a\.storyblok\.com"),
    ("CMS", "Prismic", r"images\.prismic\.io|prismic\.io"),
    ("CMS", "Strapi", r"x-powered-by:\s*strapi"),
    ("CMS", "HubSpot CMS", r"hs-sites\.com|hubspotusercontent|cdn2\.hubspot\.net"),
    ("CMS", "Bubble", r"bubble\.io|bubbleapps\.io"),
    ("CMS", "Carrd", r"carrd\.co"),
    ("CMS", "Hugo", r"generator\"?\s+content=\"?hugo"),
    ("CMS", "Jekyll", r"generator\"?\s+content=\"?jekyll"),
    ("CMS", "Docusaurus", r"generator\"?\s+content=\"?docusaurus"),
    ("CMS", "Mintlify", r"mintlify\.app|mintcdn\.com"),
    ("CMS", "GitBook", r"gitbook\.io|gitbook-x"),
    ("CMS", "ReadMe", r"readme\.io|readme\.com/static"),
    ("CMS", "Imweb", r"imweb\.me|cdn\.imweb\.me"),
    ("CMS", "Sixshop", r"sixshop\.com|cdn\.sixshop"),
    # E-commerce & Storefront Apps
    ("E-commerce", "Shopify", r"cdn\.shopify\.com|x-shopid|shopify\.theme"),
    ("E-commerce", "Shopify Plus", r"shopify\.checkout|shopifyplus"),
    ("E-commerce", "WooCommerce", r"/wp-content/plugins/woocommerce|wc-blocks-|woocommerce-js"),
    ("E-commerce", "Cafe24", r"cafe24\.com|ec-img\.cafe24|cafe24img\.com"),
    ("E-commerce", "BigCommerce", r"bigcommerce\.com|cdn11\.bigcommerce"),
    ("E-commerce", "Magento", r"mage/cookies|x-magento|static/version\d+/frontend"),
    ("E-commerce", "PrestaShop", r"prestashop|modules/ps_"),
    ("E-commerce", "Gumroad", r"gumroad\.com/js/gumroad"),
    ("E-commerce", "Recharge", r"rechargeapps\.com|rechargecdn"),
    ("E-commerce", "Yotpo", r"staticw2\.yotpo\.com"),
    ("E-commerce", "Judge.me", r"cdn\.judge\.me"),
    ("E-commerce", "Loox", r"loox\.io/widget"),
    ("E-commerce", "Gorgias", r"config\.gorgias\.chat"),
    ("E-commerce", "Attentive", r"cdn\.attn\.tv"),
    ("E-commerce", "Smile.io", r"js\.smile\.io"),
    ("E-commerce", "Privy", r"widget\.privy\.com"),
    ("E-commerce", "OptinMonster", r"a\.omappapi\.com"),
    ("E-commerce", "Memberstack", r"api\.memberstack\.io|static\.memberstack\.com"),
    # Payments, Billing & Auth
    ("Payments", "Stripe", r"js\.stripe\.com|stripe-js"),
    ("Payments", "Paddle", r"cdn\.paddle\.com"),
    ("Payments", "Lemon Squeezy", r"lemonsqueezy\.com|assets\.lemonsqueezy"),
    ("Payments", "PayPal", r"paypal\.com/sdk/js|paypalobjects\.com"),
    ("Payments", "Braintree", r"js\.braintreegateway\.com"),
    ("Payments", "Adyen", r"checkoutshopper-live\.adyen\.com"),
    ("Payments", "Klarna", r"x\.klarnacdn\.net"),
    ("Payments", "Afterpay", r"js\.afterpay\.com"),
    ("Payments", "Affirm", r"cdn1\.affirm\.com"),
    ("Payments", "Chargebee", r"js\.chargebee\.com"),
    ("Payments", "Recurly", r"js\.recurly\.com"),
    ("Payments", "Toss Payments", r"js\.tosspayments\.com"),
    ("Payments", "PortOne (Iamport)", r"cdn\.iamport\.kr|cdn\.portone\.io"),
    ("Auth/Backend", "Auth0", r"cdn\.auth0\.com|auth0-spa-js|auth0\.min\.js"),
    ("Auth/Backend", "Clerk", r"clerk\.accounts\.dev|clerk\.browser\.js"),
    ("Auth/Backend", "Supabase", r"\.supabase\.co"),
    ("Auth/Backend", "Firebase", r"gstatic\.com/firebasejs|firebaseapp\.com"),
    ("Auth/Backend", "Okta", r"oktacdn\.com"),
    # Analytics, Product & Experimentation
    ("Analytics", "Google Analytics 4", r"googletagmanager\.com/gtag/js|gtag\s*\(\s*['\"]config['\"]\s*,\s*['\"]g-[a-z0-9]{8,12}['\"]|['\"]g-[a-z0-9]{10}['\"]"),
    ("Analytics", "Google Tag Manager", r"googletagmanager\.com/gtm\.js|\bgtm-[a-z0-9]{5,10}\b"),
    ("Analytics", "PostHog", r"us\.i\.posthog\.com|eu\.i\.posthog\.com|app\.posthog\.com/static|posthog\.init\("),
    ("Analytics", "Mixpanel", r"cdn\.mxpnl\.com|mixpanel\.init\("),
    ("Analytics", "Amplitude", r"cdn\.amplitude\.com|api2\.amplitude\.com"),
    ("Analytics", "Segment", r"cdn\.segment\.com/analytics"),
    ("Analytics", "Heap", r"cdn\.heapanalytics\.com"),
    ("Analytics", "Plausible", r"plausible\.io/js/"),
    ("Analytics", "Fathom Analytics", r"cdn\.usefathom\.com"),
    ("Analytics", "Matomo", r"matomo\.js|piwik\.js"),
    ("Analytics", "Umami", r"umami\.is/script|data-website-id="),
    ("Analytics", "Adobe Analytics", r"assets\.adobedtm\.com|omtrdc\.net"),
    ("Analytics", "Hotjar", r"static\.hotjar\.com"),
    ("Analytics", "Microsoft Clarity", r"clarity\.ms/tag/"),
    ("Analytics", "FullStory", r"edge\.fullstory\.com|fullstory\.com/s/fs\.js"),
    ("Analytics", "LogRocket", r"cdn\.logrocket\.io|cdn\.lr-ingest\.io"),
    ("Analytics", "Smartlook", r"web-sdk\.smartlook\.com"),
    ("Analytics", "Vercel Analytics", r"/_vercel/insights/script\.js|va\.vercel-scripts\.com"),
    ("Analytics", "Optimizely", r"cdn\.optimizely\.com"),
    ("Analytics", "VWO", r"dev\.visualwebsiteoptimizer\.com"),
    ("Analytics", "LaunchDarkly", r"app\.launchdarkly\.com|clientstream\.launchdarkly"),
    ("Analytics", "Statsig", r"statsigapi\.net"),
    # Advertising & Attribution Pixels
    ("Ads", "Meta Pixel", r"connect\.facebook\.net/.*/fbevents\.js|fbq\("),
    ("Ads", "Google Ads", r"googleadservices\.com/pagead/conversion|\baw-\d{7,12}\b"),
    ("Ads", "LinkedIn Insight", r"snap\.licdn\.com/li\.lms-analytics"),
    ("Ads", "TikTok Pixel", r"analytics\.tiktok\.com"),
    ("Ads", "X (Twitter) Pixel", r"static\.ads-twitter\.com/uwt\.js"),
    ("Ads", "Pinterest Tag", r"s\.pinimg\.com/ct/core\.js"),
    ("Ads", "Reddit Pixel", r"redditstatic\.com/ads/pixel\.js"),
    ("Ads", "Snapchat Pixel", r"sc-static\.net/scevent\.min\.js"),
    ("Ads", "Microsoft Bing UET", r"bat\.bing\.com/bat\.js"),
    ("Ads", "Taboola", r"cdn\.taboola\.com"),
    ("Ads", "Outbrain", r"outbrain\.com/outbrain\.js"),
    ("Ads", "Google AdSense", r"pagead2\.googlesyndication\.com/pagead/js/adsbygoogle"),
    # Support, Chat, CRM & Forms
    ("Support/CRM", "Intercom", r"widget\.intercom\.io|intercomsettings"),
    ("Support/CRM", "HubSpot", r"js\.hs-scripts\.com|hs-analytics|js\.hsforms\.net"),
    ("Support/CRM", "Marketo", r"munchkin\.marketo\.net"),
    ("Support/CRM", "Salesforce Pardot", r"pi\.pardot\.com"),
    ("Support/CRM", "Klaviyo", r"static\.klaviyo\.com/onsite/js"),
    ("Support/CRM", "Braze", r"js\.appboycdn\.com|sdk\.iad-.*\.braze\.com"),
    ("Support/CRM", "Customer.io", r"assets\.customer\.io"),
    ("Support/CRM", "Mailchimp", r"chimpstatic\.com|list-manage\.com"),
    ("Support/CRM", "OneSignal", r"cdn\.onesignal\.com"),
    ("Support/CRM", "Zendesk", r"static\.zdassets\.com"),
    ("Support/CRM", "Freshchat / Freshdesk", r"wchat\.freshchat\.com|widget\.freshworks\.com"),
    ("Support/CRM", "Crisp", r"client\.crisp\.chat"),
    ("Support/CRM", "Drift", r"js\.driftt\.com"),
    ("Support/CRM", "LiveChat", r"cdn\.livechatinc\.com"),
    ("Support/CRM", "Tawk.to", r"embed\.tawk\.to"),
    ("Support/CRM", "Channel.io", r"cdn\.channel\.io"),
    ("Support/CRM", "Qualified", r"js\.qualified\.com"),
    ("Support/CRM", "Chili Piper", r"js\.chilipiper\.com"),
    ("Support/CRM", "Calendly", r"assets\.calendly\.com"),
    ("Support/CRM", "Typeform", r"embed\.typeform\.com"),
    ("Support/CRM", "Tally Forms", r"tally\.so/widgets/embed"),
    # Security, Consent, Search & Media
    ("Security/Compliance", "Cloudflare Turnstile", r"challenges\.cloudflare\.com/turnstile"),
    ("Security/Compliance", "Google reCAPTCHA", r"google\.com/recaptcha/api\.js|grecaptcha"),
    ("Security/Compliance", "hCaptcha", r"js\.hcaptcha\.com"),
    ("Security/Compliance", "OneTrust", r"cdn\.cookielaw\.org|onetrust\.com"),
    ("Security/Compliance", "Cookiebot", r"consent\.cookiebot\.com"),
    ("Security/Compliance", "CookieYes", r"cdn-cookieyes\.com"),
    ("Security/Compliance", "Osano", r"cmp\.osano\.com"),
    ("Observability", "Sentry", r"browser\.sentry-cdn\.com|ingest\.sentry\.io|sentry\.init\("),
    ("Observability", "Datadog RUM", r"datadoghq-browser-agent|datadoghq\.com/datadog-rum"),
    ("Observability", "New Relic", r"js-agent\.newrelic\.com"),
    ("Observability", "Bugsnag", r"d2wy8f7a9ursnm\.cloudfront\.net|bugsnag\.min\.js|bugsnag\.start\("),
    ("Search/Media", "Algolia", r"algoliasearch|algolia\.net|docsearch"),
    ("Search/Media", "Wistia", r"fast\.wistia\.com"),
    ("Search/Media", "Vimeo", r"player\.vimeo\.com"),
    ("Search/Media", "Mux Video", r"stream\.mux\.com"),
    ("Search/Media", "Loom", r"loom\.com/embed"),
    ("Search/Media", "Trustpilot", r"widget\.trustpilot\.com"),
]

CDN_HEADER_PATTERNS: list[tuple[str, str]] = [
    (r"cf-ray:|server:\s*cloudflare", "Cloudflare"),
    (r"x-vercel-id:|server:\s*vercel", "Vercel"),
    (r"x-amz-cf-id:|via:.*cloudfront", "AWS CloudFront"),
    (r"x-served-by:.*cache-|fastly", "Fastly"),
    (r"x-nf-request-id:|server:\s*netlify", "Netlify"),
    (r"akamai|x-akamai", "Akamai"),
    (r"x-github-request-id:|server:\s*github\.com", "GitHub Pages"),
    (r"fly-request-id:", "Fly.io"),
    (r"x-render-origin-server:", "Render"),
    (r"server:\s*shopify", "Shopify Edge"),
]

AI_BOTS = ("GPTBot", "ClaudeBot", "anthropic-ai", "PerplexityBot", "Google-Extended")
RDAP_ENDPOINT = "https://rdap.org/domain/"
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
META_DESC_RE = re.compile(
    r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']|'
    r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']description["\']',
    re.I,
)
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
SCRIPT_STYLE_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
PARKED_NS_RE = re.compile(
    r"sedoparking\.com|parkingcrew\.net|bodis\.com|dan\.com|afternic\.com|above\.com|cashparking|undeveloped\.com",
    re.I,
)
PARKED_HTML_RE = re.compile(
    r"this domain (?:is )?for sale|buy this domain|inquire about this domain|domain has expired|"
    r"parked free, courtesy of|sedo\.com/search|dan\.com/buy-domain|afternic\.com/forsale|hugedomains\.com/domain_profile",
    re.I,
)
WAF_CHALLENGE_RE = re.compile(
    r"just a moment\.\.\.|checking your browser before accessing|cf-browser-verification|attention required! \| cloudflare",
    re.I,
)
TWO_PART_TLDS = frozenset(
    {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.kr", "or.kr", "go.kr", "co.jp", "ne.jp", "com.br", "com.sg", "co.nz", "co.in", "com.mx"}
)
ALLOWED_PORTS = frozenset({None, 80, 443})
SOCIAL_LINK_PATTERNS: dict[str, re.Pattern[str]] = {
    "linkedin_url": re.compile(r"https?://(?:www\.)?linkedin\.com/(?:company|school)/[a-zA-Z0-9\-_%]+/?", re.I),
    "x_twitter_url": re.compile(r"https?://(?:www\.)?(?:x\.com|twitter\.com)/(?!intent/|share\b|home\b|search\b)[a-zA-Z0-9_]{2,30}/?", re.I),
    "github_url": re.compile(r"https?://(?:www\.)?github\.com/(?!features|pricing|about|enterprise|login|join)[a-zA-Z0-9\-_]{2,40}/?", re.I),
    "youtube_url": re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|channel/|c/|user/)[a-zA-Z0-9\-_]+/?", re.I),
}


@dataclass(frozen=True)
class AnalysisOptions:
    include_dns: bool = True
    include_ai_readiness: bool = True
    include_tls: bool = True
    include_rdap: bool = True
    flatten_output: bool = True
    timeout_seconds: float = 8.0
    base_url_override: str | None = None  # For deterministic local testing


def normalize_domain(raw: str) -> str:
    """Extract clean lowercase hostname from a domain, URL, or email string."""
    val = raw.strip().lower()
    if not val:
        return ""
    if "@" in val and "://" not in val and "/" not in val:
        val = val.split("@", 1)[1]
    if "://" not in val:
        val = f"https://{val}"
    parsed = urllib.parse.urlparse(val)
    host = (parsed.hostname or "").strip(".")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    return host


BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")
MAX_REDIRECTS = 5


def _registrable_domain(host: str) -> str:
    """Best-effort registrable root domain (e.g. 'app.stripe.com' -> 'stripe.com', 'shop.foo.co.uk' -> 'foo.co.uk')."""
    parts = [p for p in (host or "").strip().lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_non_public_ip(ip_str: str) -> bool:
    """Return True if IP address is non-global (private, loopback, link-local, CGNAT, IPv4-mapped private, etc.)."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not ip.is_global


def validate_public_host(host: str, port: int | None = None) -> tuple[bool, str | None]:
    """Validate that a target hostname/IP and port are public and safe against SSRF."""
    h = (host or "").strip().lower().strip(".")
    if not h:
        return False, "Empty host"
    if port not in ALLOWED_PORTS:
        return False, f"Blocked non-standard port: {port}"
    if h == "localhost" or any(h.endswith(sfx) for sfx in BLOCKED_HOST_SUFFIXES):
        return False, f"Blocked local/internal host: {h}"

    # Direct IP literal check (IPv4/IPv6 including cloud metadata 169.254.169.254 & CGNAT)
    clean_ip = h.strip("[]")
    try:
        ipaddress.ip_address(clean_ip)
        if _is_non_public_ip(clean_ip):
            return False, f"Blocked non-public IP: {clean_ip}"
        return True, None
    except ValueError:
        pass

    # DNS resolution check (blocks domains resolving to internal/metadata/CGNAT IPs)
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            resolved_ip = info[4][0]
            if _is_non_public_ip(resolved_ip):
                return False, f"Blocked host resolving to non-public IP: {resolved_ip}"
    except socket.gaierror:
        # Let downstream HTTP/DoH report reachability cleanly when offline/NXDOMAIN
        pass
    except Exception as exc:
        return False, f"Host validation failed: {str(exc)[:80]}"

    return True, None


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce http/https scheme, port allowlist, redirect cap, and SSRF checks on every redirect hop."""

    max_redirections = MAX_REDIRECTS

    def __init__(self, allow_loopback: bool = False) -> None:
        super().__init__()
        self.allow_loopback = allow_loopback

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            raise urllib.error.URLError(f"Blocked unsafe redirect scheme: {parsed.scheme}")
        if not self.allow_loopback:
            ok, reason = validate_public_host(parsed.hostname or "", parsed.port)
            if not ok:
                raise urllib.error.URLError(f"SSRF redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_url(req: urllib.request.Request, timeout: float, allow_loopback: bool = False):
    """Open URL with SSRF redirect protection; bypass proxy only for local test override."""
    parsed = urllib.parse.urlparse(req.full_url)
    if parsed.scheme not in ("http", "https"):
        raise urllib.error.URLError(f"Blocked unsupported URL scheme: {parsed.scheme}")

    host = parsed.hostname or ""
    if not allow_loopback:
        ok, reason = validate_public_host(host, parsed.port)
        if not ok:
            raise urllib.error.URLError(f"SSRF blocked: {reason}")

    redirect_handler = _SafeRedirectHandler(allow_loopback=allow_loopback)
    if allow_loopback and host in ("127.0.0.1", "localhost", "::1"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), redirect_handler)
    else:
        opener = urllib.request.build_opener(redirect_handler)
    return opener.open(req, timeout=timeout)


def _decode_response_body(raw_bytes: bytes, content_encoding: str, max_bytes: int) -> str:
    enc = (content_encoding or "").lower()
    if "gzip" in enc and raw_bytes[:2] == b"\x1f\x8b":
        try:
            raw_bytes = gzip.decompress(raw_bytes)[:max_bytes]
        except Exception:
            pass
    return raw_bytes[:max_bytes].decode("utf-8", errors="replace")


def fetch_http(
    url: str,
    timeout: float = 8.0,
    max_bytes: int = 350_000,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Fetch a URL and capture status, final URL, response headers, body snippet, and TTFB."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, identity",
        },
        method="GET",
    )
    start = time.perf_counter()
    try:
        with _open_url(req, timeout=timeout, allow_loopback=allow_loopback) as resp:
            raw_bytes = resp.read(max_bytes)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = _decode_response_body(raw_bytes, headers.get("content-encoding", ""), max_bytes)
            elapsed = round((time.perf_counter() - start) * 1000.0, 1)
            return {
                "ok": True,
                "status": resp.status,
                "final_url": resp.geturl(),
                "headers": headers,
                "body": body,
                "ttfb_ms": elapsed,
                "error": None,
            }
    except urllib.error.HTTPError as err:
        elapsed = round((time.perf_counter() - start) * 1000.0, 1)
        headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        try:
            raw_bytes = err.read(max_bytes)
            body = _decode_response_body(raw_bytes, headers.get("content-encoding", ""), max_bytes)
        except Exception:
            body = ""
        return {
            "ok": False,
            "status": err.code,
            "final_url": err.geturl() if hasattr(err, "geturl") else url,
            "headers": headers,
            "body": body,
            "ttfb_ms": elapsed,
            "error": f"HTTP {err.code}",
        }
    except Exception as exc:
        elapsed = round((time.perf_counter() - start) * 1000.0, 1)
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": "",
            "ttfb_ms": elapsed,
            "error": str(exc)[:140],
        }


def query_doh(name: str, record_type: str, timeout: float = 6.0) -> list[str]:
    """Query DNS records via DNS-over-HTTPS JSON API (Cloudflare with Google fallback)."""
    qs = urllib.parse.urlencode({"name": name, "type": record_type})
    for endpoint in DOH_ENDPOINTS:
        req = urllib.request.Request(
            f"{endpoint}?{qs}",
            headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
        )
        try:
            with _open_url(req, timeout=timeout) as resp:
                data = json.loads(resp.read(100_000).decode("utf-8", errors="replace"))
                answers = data.get("Answer") or []
                values = []
                for ans in answers:
                    raw_val = str(ans.get("data", "")).strip()
                    if raw_val:
                        # Remove wrapping quotes from TXT records
                        if raw_val.startswith('"') and raw_val.endswith('"'):
                            raw_val = raw_val[1:-1].replace('" "', "")
                        values.append(raw_val)
                return values
        except Exception:
            continue
    return []


def inspect_dns_records(
    mx_records: list[str],
    txt_records: list[str],
    ns_records: list[str],
    dmarc_records: list[str],
) -> dict[str, Any]:
    """Pure parser converting raw DNS records into B2B intelligence signals."""
    mx_blob = "\n".join(mx_records).lower()
    ns_blob = "\n".join(ns_records).lower()
    txt_blob = "\n".join(txt_records)

    email_provider = "Unknown / Custom"
    if not mx_records:
        email_provider = "No MX Record"
    else:
        for pat, name in EMAIL_MX_PATTERNS:
            if re.search(pat, mx_blob, re.I):
                email_provider = name
                break

    dns_provider = "Unknown / Custom"
    for pat, name in DNS_NS_PATTERNS:
        if re.search(pat, ns_blob, re.I):
            dns_provider = name
            break

    hidden_saas: list[str] = []
    hidden_saas_evidence: dict[str, str] = {}
    for pat, saas_name in TXT_SAAS_PATTERNS:
        if saas_name in hidden_saas:
            continue
        for raw_txt in txt_records:
            if re.search(pat, raw_txt, re.I):
                hidden_saas.append(saas_name)
                hidden_saas_evidence[saas_name] = raw_txt[:110]
                break

    is_parked_ns = bool(PARKED_NS_RE.search(ns_blob))

    spf_record = next((r for r in txt_records if r.lower().startswith("v=spf1")), None)
    spf_status = "missing"
    if spf_record:
        if "-all" in spf_record.lower():
            spf_status = "strict (-all)"
        elif "~all" in spf_record.lower():
            spf_status = "softfail (~all)"
        else:
            spf_status = "permissive"

    dmarc_record = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), None)
    dmarc_policy = "missing"
    if dmarc_record:
        m = re.search(r"\bp=(reject|quarantine|none)\b", dmarc_record, re.I)
        dmarc_policy = m.group(1).lower() if m else "present"

    return {
        "email_provider": email_provider,
        "dns_provider": dns_provider,
        "hidden_saas": hidden_saas,
        "hidden_saas_evidence": hidden_saas_evidence,
        "is_parked_ns": is_parked_ns,
        "spf_status": spf_status,
        "dmarc_policy": dmarc_policy,
        "mx_count": len(mx_records),
        "ns_records": ns_records[:4],
    }


def inspect_rdap(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    """Query public RDAP (Verisign direct for .com/.net with rdap.org fallback) for domain age and registrar."""
    qdom = urllib.parse.quote(domain)
    endpoints: list[str] = []
    if domain.endswith(".com"):
        endpoints.append(f"https://rdap.verisign.com/com/v1/domain/{qdom}")
    elif domain.endswith(".net"):
        endpoints.append(f"https://rdap.verisign.com/net/v1/domain/{qdom}")
    endpoints.append(f"{RDAP_ENDPOINT}{qdom}")

    data: dict[str, Any] | None = None
    for ep in endpoints:
        req = urllib.request.Request(
            ep,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "DomainIntelRDAP/4.0"},
            method="GET",
        )
        try:
            with _open_url(req, timeout=timeout, allow_loopback=False) as resp:
                data = json.loads(resp.read(200_000).decode("utf-8", errors="replace"))
                break
        except Exception:
            continue
    if not data:
        return {
            "domain_created_date": None,
            "domain_expires_date": None,
            "domain_age_years": None,
            "domain_registrar": None,
        }

    created_iso = None
    expires_iso = None
    for ev in data.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        ev_date = str(ev.get("eventDate") or "")
        if action == "registration" and ev_date and not created_iso:
            created_iso = ev_date
        elif action == "expiration" and ev_date and not expires_iso:
            expires_iso = ev_date

    age_years = None
    created_date_short = created_iso[:10] if created_iso and len(created_iso) >= 10 else None
    expires_date_short = expires_iso[:10] if expires_iso and len(expires_iso) >= 10 else None
    if created_iso:
        try:
            parsed = dt.datetime.fromisoformat(created_iso.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            delta_days = max(0.0, (dt.datetime.now(dt.timezone.utc) - parsed).total_seconds() / 86400.0)
            age_years = round(delta_days / 365.25, 1)
        except Exception:
            pass

    registrar = None
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3]).strip()[:100]
                        break
            if registrar:
                break

    return {
        "domain_created_date": created_date_short,
        "domain_expires_date": expires_date_short,
        "domain_age_years": age_years,
        "domain_registrar": registrar,
    }


def inspect_tls(hostname: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any]:
    """Inspect TLS version, issuer org/CN, and days remaining until expiration."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version()
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
                issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown"
                not_after = cert.get("notAfter")
                days_left = None
                if not_after:
                    exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                    days_left = int((exp - dt.datetime.now(dt.timezone.utc)).total_seconds() // 86400)
                return {
                    "tls_ok": True,
                    "tls_protocol": protocol,
                    "tls_issuer": issuer,
                    "tls_days_left": days_left,
                    "tls_expiring_soon": bool(days_left is not None and days_left < 30),
                }
    except Exception as exc:
        return {
            "tls_ok": False,
            "tls_protocol": None,
            "tls_issuer": None,
            "tls_days_left": None,
            "tls_expiring_soon": False,
            "tls_error": str(exc)[:100],
        }


def fingerprint_web_stack(headers: dict[str, str], body: str) -> dict[str, Any]:
    """Extract CDN/hosting, web tech stack, CMS/e-commerce, metadata, and sales links."""
    header_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
    combined = f"{header_text}\n{body}".lower()

    cdn_hosting = "Unknown / Self-Hosted"
    for pat, name in CDN_HEADER_PATTERNS:
        if re.search(pat, header_text.lower(), re.I):
            cdn_hosting = name
            break

    detected: list[str] = []
    web_tech_evidence: dict[str, str] = {}
    cms_ecom: list[str] = []
    analytics_ads: list[str] = []
    for category, name, pat in WEB_TECH_PATTERNS:
        m = re.search(pat, combined, re.I)
        if m:
            if name not in detected:
                detected.append(name)
                web_tech_evidence[name] = m.group(0)[:80]
            if category in ("CMS", "E-commerce") and name not in cms_ecom:
                cms_ecom.append(name)
            if category in ("Analytics", "Ads") and name not in analytics_ads:
                analytics_ads.append(name)

    title_m = TITLE_RE.search(body)
    page_title = re.sub(r"\s+", " ", html_lib.unescape(title_m.group(1))).strip()[:140] if title_m else ""
    desc_m = META_DESC_RE.search(body)
    meta_desc = ""
    if desc_m:
        raw_desc = desc_m.group(1) or desc_m.group(2) or ""
        meta_desc = re.sub(r"\s+", " ", html_lib.unescape(raw_desc)).strip()[:220]

    has_json_ld = bool(re.search(r'type=["\']application/ld\+json["\']', body, re.I))

    # Sales & outreach signals from homepage links
    lower_body = body.lower()
    has_careers = bool(re.search(r'href=["\'][^"\']*(/careers|/jobs|greenhouse\.io|lever\.co|ashbyhq\.com)', lower_body))
    has_pricing = bool(re.search(r'href=["\'][^"\']*/pricing', lower_body))
    has_docs = bool(re.search(r'href=["\'][^"\']*(/docs|docs\.|developers\.)', lower_body))

    visible_body = SCRIPT_STYLE_RE.sub(" ", body)
    emails = sorted(
        {
            e.lower()
            for e in EMAIL_RE.findall(visible_body)
            if not e.lower().endswith((".png", ".jpg", ".svg", ".webp", ".css", ".js"))
            and not re.match(r"^[0-9a-f]{20,}@", e.lower())
            and not any(noise in e.lower().split("@", 1)[1] for noise in ("sentry.io", "errors.", "ingest.", "example.", "wixpress.com", "onetrust.com", "intercom.io"))
        }
    )[:5]

    social_links: dict[str, str | None] = {}
    for key, pat in SOCIAL_LINK_PATTERNS.items():
        m = pat.search(body)
        social_links[key] = m.group(0).rstrip("/") if m else None

    security_headers = {
        "hsts": "strict-transport-security" in headers,
        "csp": "content-security-policy" in headers,
        "x_frame_options": "x-frame-options" in headers,
        "x_content_type_options": "x-content-type-options" in headers,
        "referrer_policy": "referrer-policy" in headers,
    }

    is_parked_html = bool(PARKED_HTML_RE.search(body[:80_000]))
    is_waf_challenge = bool(WAF_CHALLENGE_RE.search(body[:20_000]))

    return {
        "cdn_hosting": cdn_hosting,
        "web_technologies": detected,
        "web_tech_evidence": web_tech_evidence,
        "cms_ecommerce": ", ".join(cms_ecom) if cms_ecom else "Custom / None Detected",
        "analytics_ads": analytics_ads,
        "page_title": page_title,
        "meta_description": meta_desc,
        "has_json_ld": has_json_ld,
        "has_careers_page": has_careers,
        "has_pricing_page": has_pricing,
        "has_docs_page": has_docs,
        "is_parked_html": is_parked_html,
        "is_waf_challenge": is_waf_challenge,
        "public_emails": emails,
        "social_links": social_links,
        "security_headers": security_headers,
    }


def parse_robots_ai_policy(robots_txt: str) -> dict[str, str]:
    """Parse robots.txt for AI crawler allow/disallow directives."""
    if not robots_txt.strip():
        return {bot: "allowed (no robots.txt)" for bot in AI_BOTS}

    blocks: dict[str, list[str]] = {}
    current_agents: list[str] = []
    for raw_line in robots_txt.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        kl = key.lower()
        if kl == "user-agent":
            if current_agents and any(blocks.get(a) for a in current_agents):
                current_agents = [val.lower()]
            else:
                current_agents.append(val.lower())
            blocks.setdefault(val.lower(), [])
        elif kl in ("disallow", "allow") and current_agents:
            for ag in current_agents:
                blocks.setdefault(ag, []).append(f"{kl}:{val}")

    policy: dict[str, str] = {}
    wildcard_rules = blocks.get("*", [])
    for bot in AI_BOTS:
        rules = blocks.get(bot.lower(), wildcard_rules)
        if any(r == "disallow:/" for r in rules):
            policy[bot] = "blocked"
        elif any(r.startswith("disallow:") and len(r) > len("disallow:") for r in rules):
            policy[bot] = "partial"
        else:
            policy[bot] = "allowed"
    return policy


def compute_scores(
    dns_info: dict[str, Any],
    tls_info: dict[str, Any],
    sec_headers: dict[str, bool],
    has_llms_txt: bool,
    has_json_ld: bool,
    ai_bot_policy: dict[str, str],
) -> tuple[int, int]:
    """Compute transparent 0-100 Security Score and 0-100 AI-Readiness Score."""
    sec = 0
    if tls_info.get("tls_ok"):
        sec += 25
        if tls_info.get("tls_protocol") == "TLSv1.3":
            sec += 5
        if not tls_info.get("tls_expiring_soon"):
            sec += 5
    if dns_info.get("spf_status") == "strict (-all)":
        sec += 15
    elif dns_info.get("spf_status") in ("softfail (~all)", "permissive"):
        sec += 10
    dmarc = dns_info.get("dmarc_policy")
    if dmarc == "reject":
        sec += 25
    elif dmarc == "quarantine":
        sec += 18
    elif dmarc == "none":
        sec += 8
    sec += sum(5 for present in sec_headers.values() if present)  # up to 25

    ai = 0
    if has_llms_txt:
        ai += 40
    if has_json_ld:
        ai += 20
    bot_points = 0.0
    for v in ai_bot_policy.values():
        if v.startswith("allowed"):
            bot_points += 1.0
        elif v == "partial":
            bot_points += 0.85
    ai += int(round((bot_points / max(1, len(AI_BOTS))) * 40))

    return min(100, sec), min(100, ai)


def build_outreach_triggers(
    http_status: int | None,
    http_blocked: bool,
    is_parked_domain: bool,
    include_ai_readiness: bool,
    dns_info: dict[str, Any],
    tls_info: dict[str, Any],
    web: dict[str, Any],
    rdap_info: dict[str, Any],
    has_llms_txt: bool,
    ai_bot_policy: dict[str, str],
) -> tuple[list[str], str]:
    """Generate actionable B2B outbound / agency pitch triggers and a 1-line outreach hook."""
    if is_parked_domain:
        return ["PARKED_OR_FOR_SALE"], "Domain appears parked or for sale; excluded from active outreach gaps."

    http_ok = (http_status is not None and 200 <= http_status < 400) and (not http_blocked)
    has_dns = (
        dns_info.get("email_provider") not in (None, "", "No MX Record", "Skipped", "Unknown / Custom")
        or dns_info.get("dns_provider") not in (None, "", "Skipped", "Unknown / Custom")
        or bool(dns_info.get("hidden_saas"))
    )
    if not http_ok and not has_dns:
        return [], "Domain unreachable or WAF-blocked; no verified gaps."

    triggers: list[str] = []
    notes: list[str] = []

    if has_dns or http_ok:
        dmarc = dns_info.get("dmarc_policy")
        if dmarc == "missing":
            triggers.append("MISSING_DMARC")
            notes.append("no DMARC email protection")
        elif dmarc == "none":
            triggers.append("WEAK_DMARC_NONE")
            notes.append("DMARC set to monitor-only (p=none)")

        if dns_info.get("spf_status") == "missing":
            triggers.append("MISSING_SPF")
            notes.append("missing SPF record")

    if tls_info.get("tls_expiring_soon"):
        triggers.append("SSL_EXPIRING_SOON")
        notes.append(f"SSL expires in {tls_info.get('tls_days_left')}d")

    if http_ok:
        if include_ai_readiness and not has_llms_txt:
            triggers.append("MISSING_LLMS_TXT")
            notes.append("missing /llms.txt for AI search")

        if not web.get("has_json_ld"):
            triggers.append("MISSING_JSON_LD")
            notes.append("no JSON-LD structured schema")

        if include_ai_readiness and any(v == "blocked" for v in ai_bot_policy.values()):
            triggers.append("AI_BOTS_BLOCKED")
            notes.append("blocking AI search crawlers in robots.txt")

        if "Shopify" in web.get("web_technologies", []) and "Klaviyo" not in dns_info.get("hidden_saas", []) and "Klaviyo" not in web.get("web_technologies", []):
            triggers.append("SHOPIFY_WITHOUT_KLAVIYO")
            notes.append("Shopify store without Klaviyo detected")

    if len(dns_info.get("hidden_saas", [])) >= 6:
        triggers.append("HIGH_SAAS_MATURITY")

    age = rdap_info.get("domain_age_years")
    if isinstance(age, (int, float)) and age <= 3.0:
        triggers.append("YOUNG_STARTUP_DOMAIN")

    if notes:
        hook = f"Actionable gaps detected: {', '.join(notes[:3])}."
    else:
        hook = "Strong technical hygiene (DMARC, TLS, and AI-readiness signals present)."
    return triggers, hook


def compact_domain_record(record: dict[str, Any]) -> dict[str, Any]:
    """Compact LLM/MCP-friendly projection (~60% fewer tokens while keeping key B2B signals & evidence)."""
    keys = (
        "schema_version",
        "domain",
        "http_status",
        "http_blocked",
        "is_parked_domain",
        "domain_age_years",
        "email_provider",
        "cdn_hosting",
        "cms_ecommerce",
        "hidden_saas_summary",
        "web_tech_summary",
        "security_score",
        "dmarc_policy",
        "has_llms_txt",
        "ai_readiness_score",
        "outreach_triggers_summary",
        "outreach_hook",
        "evidence_summary",
        "linkedin_url",
        "change_status",
        "has_changes",
        "diff_summary",
        "error",
    )
    return {k: record[k] for k in keys if k in record}


def analyze_domain(raw_domain: str, options: AnalysisOptions | None = None) -> dict[str, Any]:
    """Run full lightweight B2B intelligence audit on a single domain."""
    opts = options or AnalysisOptions()
    domain = normalize_domain(raw_domain)
    checked_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    if not domain:
        return {
            "schema_version": SCHEMA_VERSION,
            "input": raw_domain,
            "domain": "",
            "error": "Invalid or empty domain",
            "checked_at_utc": checked_at,
        }

    allow_loopback = bool(opts.base_url_override)
    if not allow_loopback:
        is_safe, reason = validate_public_host(domain)
        if not is_safe:
            return {
                "schema_version": SCHEMA_VERSION,
                "domain": domain,
                "final_url": None,
                "http_status": None,
                "http_blocked": False,
                "is_parked_domain": False,
                "ttfb_ms": 0.0,
                "checked_at_utc": checked_at,
                "error": f"Blocked unsafe target (SSRF protection): {reason}",
            }

    root_domain = _registrable_domain(domain)
    base_url = opts.base_url_override.rstrip("/") if opts.base_url_override else f"https://{domain}"
    timeout = opts.timeout_seconds

    # Run independent network checks concurrently per domain (DNS & RDAP always on registrable root domain)
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
        fut_home = pool.submit(fetch_http, base_url, timeout, 350_000, allow_loopback)
        fut_tls = pool.submit(inspect_tls, domain, 443, timeout) if (opts.include_tls and not opts.base_url_override) else None
        fut_rdap = pool.submit(inspect_rdap, root_domain, timeout) if (opts.include_rdap and not opts.base_url_override) else None
        fut_mx = pool.submit(query_doh, root_domain, "MX", timeout) if (opts.include_dns and not opts.base_url_override) else None
        fut_txt = pool.submit(query_doh, root_domain, "TXT", timeout) if (opts.include_dns and not opts.base_url_override) else None
        fut_ns = pool.submit(query_doh, root_domain, "NS", timeout) if (opts.include_dns and not opts.base_url_override) else None
        fut_dmarc = pool.submit(query_doh, f"_dmarc.{root_domain}", "TXT", timeout) if (opts.include_dns and not opts.base_url_override) else None
        fut_robots = pool.submit(fetch_http, f"{base_url}/robots.txt", timeout, 64_000, allow_loopback) if opts.include_ai_readiness else None
        fut_llms = pool.submit(fetch_http, f"{base_url}/llms.txt", timeout, 64_000, allow_loopback) if opts.include_ai_readiness else None

        home = fut_home.result()
        used_www_fallback = False
        # Fallback to www. if apex failed to connect
        if home["status"] is None and not opts.base_url_override:
            www_home = fetch_http(f"https://www.{domain}", timeout)
            if www_home["status"] is not None:
                home = www_home
                used_www_fallback = True

        tls_info = fut_tls.result() if fut_tls else {"tls_ok": None, "tls_protocol": None, "tls_issuer": None, "tls_days_left": None, "tls_expiring_soon": False}
        rdap_info = (
            fut_rdap.result()
            if fut_rdap
            else {"domain_created_date": None, "domain_expires_date": None, "domain_age_years": None, "domain_registrar": None}
        )
        dns_info = (
            inspect_dns_records(fut_mx.result(), fut_txt.result(), fut_ns.result(), fut_dmarc.result())
            if fut_mx and fut_txt and fut_ns and fut_dmarc
            else {
                "email_provider": "Skipped",
                "dns_provider": "Skipped",
                "hidden_saas": [],
                "hidden_saas_evidence": {},
                "is_parked_ns": False,
                "spf_status": "skipped",
                "dmarc_policy": "skipped",
                "mx_count": 0,
                "ns_records": [],
            }
        )
        robots_res = fut_robots.result() if fut_robots else None
        llms_res = fut_llms.result() if fut_llms else None

        # Keep TLS, robots.txt, and llms.txt consistent with working www. host on fallback
        if used_www_fallback:
            www_base = f"https://www.{domain}"
            f_tls2 = pool.submit(inspect_tls, f"www.{domain}", 443, timeout) if (opts.include_tls and not tls_info.get("tls_ok")) else None
            f_rob2 = pool.submit(fetch_http, f"{www_base}/robots.txt", timeout, 64_000, False) if opts.include_ai_readiness else None
            f_llm2 = pool.submit(fetch_http, f"{www_base}/llms.txt", timeout, 64_000, False) if opts.include_ai_readiness else None
            if f_tls2:
                tls_info = f_tls2.result()
            if f_rob2:
                robots_res = f_rob2.result()
            if f_llm2:
                llms_res = f_llm2.result()

    web = fingerprint_web_stack(home["headers"], home["body"])
    http_blocked = bool(
        (isinstance(home["status"], int) and home["status"] in (403, 429, 503))
        or web["is_waf_challenge"]
    )
    is_parked_domain = bool(dns_info.get("is_parked_ns") or web["is_parked_html"])

    if not opts.include_ai_readiness:
        ai_bot_policy: dict[str, str] = {}
    elif robots_res is None or robots_res["status"] is None or (robots_res["status"] >= 400 and robots_res["status"] != 404):
        ai_bot_policy = {bot: "unknown (fetch blocked)" for bot in AI_BOTS}
    else:
        robots_body = robots_res["body"] if robots_res["status"] == 200 else ""
        ai_bot_policy = parse_robots_ai_policy(robots_body)

    has_llms_txt = bool(
        llms_res
        and llms_res["status"] == 200
        and len(llms_res["body"].strip()) >= 20
        and "<html" not in llms_res["body"][:200].lower()
    )
    llms_txt_bytes = len(llms_res["body"].encode("utf-8")) if has_llms_txt and llms_res else 0

    sec_score, ai_score = compute_scores(
        dns_info, tls_info, web["security_headers"], has_llms_txt, web["has_json_ld"], ai_bot_policy
    )
    outreach_triggers, outreach_hook = build_outreach_triggers(
        home["status"],
        http_blocked,
        is_parked_domain,
        opts.include_ai_readiness,
        dns_info,
        tls_info,
        web,
        rdap_info,
        has_llms_txt,
        ai_bot_policy,
    )

    # Verifiable raw evidence snippets (proves detected hidden SaaS & web technologies for SDR/Clay trust)
    evidence_items: list[str] = []
    for tool_name, raw_txt in list(dns_info.get("hidden_saas_evidence", {}).items())[:6]:
        evidence_items.append(f"DNS[{tool_name}]: {raw_txt}")
    for tech_name, match_tok in list(web.get("web_tech_evidence", {}).items())[:5]:
        evidence_items.append(f"WEB[{tech_name}]: {match_tok}")

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "domain": domain,
        "root_domain": root_domain,
        "final_url": home["final_url"],
        "http_status": home["status"],
        "http_blocked": http_blocked,
        "is_parked_domain": is_parked_domain,
        "ttfb_ms": home["ttfb_ms"],
        "checked_at_utc": checked_at,
        "page_title": web["page_title"],
        "meta_description": web["meta_description"],
        "email_provider": dns_info["email_provider"],
        "dns_provider": dns_info["dns_provider"],
        "domain_created_date": rdap_info["domain_created_date"],
        "domain_expires_date": rdap_info["domain_expires_date"],
        "domain_age_years": rdap_info["domain_age_years"],
        "domain_registrar": rdap_info["domain_registrar"],
        "cdn_hosting": web["cdn_hosting"],
        "cms_ecommerce": web["cms_ecommerce"],
        "hidden_saas": dns_info["hidden_saas"],
        "hidden_saas_evidence": dns_info.get("hidden_saas_evidence", {}),
        "web_technologies": web["web_technologies"],
        "analytics_ads": web["analytics_ads"],
        "security_score": sec_score,
        "spf_status": dns_info["spf_status"],
        "dmarc_policy": dns_info["dmarc_policy"],
        "tls_protocol": tls_info.get("tls_protocol"),
        "tls_issuer": tls_info.get("tls_issuer"),
        "tls_days_left": tls_info.get("tls_days_left"),
        "tls_expiring_soon": tls_info.get("tls_expiring_soon", False),
        "security_headers": web["security_headers"],
        "has_llms_txt": has_llms_txt,
        "llms_txt_bytes": llms_txt_bytes,
        "has_json_ld": web["has_json_ld"],
        "ai_bot_policy": ai_bot_policy,
        "ai_readiness_score": ai_score,
        "has_careers_page": web["has_careers_page"],
        "has_pricing_page": web["has_pricing_page"],
        "has_docs_page": web["has_docs_page"],
        "linkedin_url": web["social_links"]["linkedin_url"],
        "x_twitter_url": web["social_links"]["x_twitter_url"],
        "github_url": web["social_links"]["github_url"],
        "youtube_url": web["social_links"]["youtube_url"],
        "outreach_triggers": outreach_triggers,
        "outreach_hook": outreach_hook,
        "evidence_snippets": evidence_items,
        "public_emails": web["public_emails"],
        "error": home["error"],
    }

    if opts.flatten_output:
        result["hidden_saas_summary"] = ", ".join(dns_info["hidden_saas"])
        result["web_tech_summary"] = ", ".join(web["web_technologies"])
        result["analytics_ads_summary"] = ", ".join(web["analytics_ads"])
        result["outreach_triggers_summary"] = ", ".join(outreach_triggers)
        result["evidence_summary"] = " | ".join(evidence_items[:6])
        result["public_emails_summary"] = ", ".join(web["public_emails"])
        result["gptbot_policy"] = ai_bot_policy.get("GPTBot", "unknown")
        result["claudebot_policy"] = ai_bot_policy.get("ClaudeBot", "unknown")

    return result


def analyze_domains_batch(
    raw_domains: list[str],
    options: AnalysisOptions | None = None,
    max_concurrency: int = 10,
) -> list[dict[str, Any]]:
    """Deduplicate and analyze a batch of domains concurrently, preserving input order."""
    opts = options or AnalysisOptions()
    seen: set[str] = set()
    unique_domains: list[str] = []
    for raw in raw_domains:
        norm = normalize_domain(raw)
        if norm and norm not in seen:
            seen.add(norm)
            unique_domains.append(norm)

    if not unique_domains:
        return []

    workers = max(1, min(25, int(max_concurrency), len(unique_domains)))
    ordered: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(analyze_domain, d, opts): d for d in unique_domains}
        for fut in concurrent.futures.as_completed(future_map):
            dom = future_map[fut]
            ordered[dom] = fut.result()

    return [ordered[d] for d in unique_domains]
