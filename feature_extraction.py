"""
Modernized Feature Extraction & Threat Intelligence Engine for Phishing Detection.

Maintains backward compatibility with 30-feature and 9-feature models (UCI dataset format)
while introducing modern threat detection layers:
- Brand Impersonation & Typosquatting Engine
- Punycode & IDN Homograph Attack Detection
- High-Risk & Suspicious TLD Analysis
- Domain Shannon Entropy (DGA / Algorithmically Generated Domains)
- Cloud & Free Hosting Credential Harvesting Detection
- CDN-Aware Asset Extraction (prevents false positives on modern websites)
- Form Action & Hidden Phishing Iframe Inspection
- Multi-part ccTLD Awareness (fixes .co.uk, .gov.in, etc.)
"""

import ipaddress
import math
import re
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import requests
import whois
from bs4 import BeautifulSoup

TIMEOUT = 5

FEATURE_NAMES = [
    "having_IP_Address", "URL_Length", "Shortining_Service", "having_At_Symbol",
    "double_slash_redirecting", "Prefix_Suffix", "having_Sub_Domain", "SSLfinal_State",
    "Domain_registeration_length", "Favicon", "port", "HTTPS_token", "Request_URL",
    "URL_of_Anchor", "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
    "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe", "age_of_domain",
    "DNSRecord", "web_traffic", "Page_Rank", "Google_Index", "Links_pointing_to_page",
    "Statistical_report",
]

URL_ONLY_FEATURE_NAMES = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "port",
    "HTTPS_token",
]

SHORTENING_SERVICES = (
    r"bit\.ly|goo\.gl|shorte\.st|tinyurl\.com|tiny\.cc|ow\.ly|t\.co|is\.gd|buff\.ly|"
    r"adf\.ly|bit\.do|cutt\.ly|rb\.gy|v\.gd|qr\.net|t\.ly|shorturl\.at"
)

SUSPICIOUS_PATH_WORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account",
    "security", "secure", "update", "password", "confirm", "authentication",
    "auth", "banking", "wallet", "recovery", "suspend", "billing", "invoice",
    "kyc", "session", "passcode", "credential"
)

HIGH_RISK_TLDS = {
    "xyz", "top", "buzz", "work", "click", "gq", "cf", "tk", "ml", "ga",
    "zip", "mov", "country", "kim", "stream", "men", "loan", "fit", "surf",
    "rest", "casa", "icu", "bar", "lat"
}

KNOWN_CDNS_AND_CLOUD = {
    "cloudflare.com", "cloudfront.net", "googleapis.com", "gstatic.com",
    "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "amazonaws.com",
    "akamaihd.net", "akamaized.net", "fastly.net", "bootstrapcdn.com",
    "fbcdn.net", "twimg.com", "licdn.com", "google.com", "github.com",
    "wp.com", "wordpress.com", "azureedge.net", "s3.amazonaws.com"
}

POPULAR_BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "google": ["google.com", "accounts.google.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "login.microsoftonline.com"],
    "apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in"],
    "netflix": ["netflix.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "roblox": ["roblox.com"],
    "telegram": ["telegram.org", "t.me"],
    "linkedin": ["linkedin.com"],
    "outlook": ["outlook.com", "hotmail.com"]
}

CLOUD_HOSTING_PLATFORMS = {
    "firebaseapp.com", "web.app", "vercel.app", "pages.dev", "github.io",
    "workers.dev", "notion.site", "glitch.me", "netlify.app", "render.com",
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com"
}

COMMON_MULTI_PART_TLDS = {
    "co.uk", "gov.uk", "ac.uk", "org.uk", "ltd.uk",
    "co.in", "gov.in", "net.in", "org.in", "ac.in",
    "com.au", "gov.au", "edu.au", "org.au", "net.au",
    "co.jp", "ne.jp", "ac.jp", "go.jp",
    "co.za", "org.za", "gov.za",
    "co.nz", "net.nz", "govt.nz",
    "com.br", "org.br", "gov.br",
    "com.sg", "edu.sg", "gov.sg"
}


# ==================== Core Helpers ====================

def normalize_url(url):
    raw = url.strip()
    if not raw.lower().startswith(("http://", "https://")):
        raw = "http://" + raw
    return raw


def get_domain_and_root(url):
    """
    Returns (domain, root_domain, subdomains, tld).
    Correctly recognizes multi-part TLDs like .co.uk, .gov.in, etc.
    """
    parsed = urlparse(normalize_url(url))
    raw_host = (parsed.hostname or "").lower()
    host = raw_host.removeprefix("www.")

    if not host:
        return "", "", [], ""

    parts = [p for p in host.split(".") if p]
    if len(parts) <= 1:
        return host, host, [], ""

    # Check for multi-part TLD
    tld = parts[-1]
    if len(parts) >= 2:
        potential_two_part = f"{parts[-2]}.{parts[-1]}"
        if potential_two_part in COMMON_MULTI_PART_TLDS:
            if len(parts) >= 3:
                root_domain = f"{parts[-3]}.{potential_two_part}"
                subdomains = parts[:-3]
            else:
                root_domain = host
                subdomains = []
            return host, root_domain, subdomains, potential_two_part

    # Standard single-part TLD
    root_domain = f"{parts[-2]}.{parts[-1]}"
    subdomains = parts[:-2]
    return host, root_domain, subdomains, tld


def calculate_entropy(text):
    """Calculate Shannon Entropy of a string to detect randomized/DGA domains."""
    if not text:
        return 0.0
    probabilities = [float(text.count(c)) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probabilities)


def levenshtein_distance(s1, s2):
    """Calculate edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def _is_private_or_local_host(domain):
    """Guard against SSRF (Server-Side Request Forgery)."""
    if not domain or domain == "localhost":
        return True

    try:
        ip = ipaddress.ip_address(domain)
        return not ip.is_global
    except ValueError:
        pass

    try:
        addresses = {
            info[4][0]
            for info in socket.getaddrinfo(domain, None)
        }
        return any(not ipaddress.ip_address(addr).is_global for addr in addresses)
    except (socket.gaierror, ValueError):
        return False


def _safe_get(url):
    """Safely fetch target webpage with strict timeouts, SSRF guard (including redirects), and size limit."""
    from urllib.parse import urljoin

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    current_url = url
    history = []

    try:
        for _ in range(5):
            parsed = urlparse(current_url)
            if parsed.scheme.lower() not in ("http", "https"):
                return None

            domain, _, _, _ = get_domain_and_root(current_url)
            if _is_private_or_local_host(domain):
                return None

            response = requests.get(
                current_url,
                headers=headers,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
            )

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()
                if not location:
                    return None
                history.append(response)
                current_url = urljoin(current_url, location)
                continue

            # Download up to 2MB to prevent memory bloat
            content = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                content.extend(chunk)
                if len(content) > 2 * 1024 * 1024:
                    break
            response._content = bytes(content)
            response.history = history
            return response

        return None
    except Exception:
        return None


def _safe_whois(domain):
    try:
        return whois.whois(domain)
    except Exception:
        return None


# ==================== Modern Threat Detection Layers ====================

def detect_brand_impersonation(url):
    """
    Detect if the URL impersonates high-profile brands (e.g., PayPal, Google, Bank of America).
    Checks root domains, subdomains, hyphenated keywords, and path keywords.
    """
    domain, root_domain, subdomains, _ = get_domain_and_root(url)
    parsed = urlparse(normalize_url(url))
    path_and_query = (parsed.path + " " + parsed.query).lower()

    findings = []
    has_lure_words = any(w in path_and_query or w in domain for w in SUSPICIOUS_PATH_WORDS)

    for brand, legit_domains in POPULAR_BRANDS.items():
        is_legit_domain = any(root_domain == ld or domain.endswith("." + ld) for ld in legit_domains)

        if is_legit_domain:
            continue

        # Check 1: Brand name in subdomains (e.g., paypal.com.account-update.info)
        for sub in subdomains:
            if brand in sub:
                findings.append({
                    "brand": brand,
                    "type": "subdomain_spoofing",
                    "severity": "critical",
                    "detail": f"Subdomain '{sub}' impersonates brand '{brand.title()}' on an unrelated root domain ({root_domain})."
                })

        # Check 2: Brand in hyphenated domain (e.g., paypal-security.com)
        if brand in root_domain:
            findings.append({
                "brand": brand,
                "type": "domain_spoofing",
                "severity": "critical",
                "detail": f"Root domain '{root_domain}' contains brand name '{brand.title()}' without official ownership."
            })

        # Check 3: Typosquatting / Lookalike domains (e.g., paypa1, micros0ft)
        clean_root = root_domain.split(".")[0]
        if len(brand) >= 4 and len(clean_root) >= 4:
            dist = levenshtein_distance(clean_root, brand)
            if dist == 1:
                findings.append({
                    "brand": brand,
                    "type": "typosquatting",
                    "severity": "critical",
                    "detail": f"Domain name '{clean_root}' is a lookalike/typosquat of brand '{brand.title()}' (edit distance 1)."
                })

        # Check 4: Brand name in path combined with suspicious credential harvesting path
        if brand in path_and_query and has_lure_words:
            findings.append({
                "brand": brand,
                "type": "credential_harvesting_path",
                "severity": "high",
                "detail": f"URL path/query targets '{brand.title()}' credentials on an unauthorized domain."
            })

    return findings


def detect_cloud_abuse(url):
    """
    Detects credential phishing pages hosted on legitimate free cloud hosts
    (e.g., Firebase, Vercel, GitHub Pages, Google Sites).
    """
    domain, root_domain, _, _ = get_domain_and_root(url)
    parsed = urlparse(normalize_url(url))
    path = parsed.path.lower()

    is_cloud_host = any(domain.endswith(host) for host in CLOUD_HOSTING_PLATFORMS)
    has_lure_words = any(w in path for w in SUSPICIOUS_PATH_WORDS)

    if is_cloud_host and has_lure_words:
        matched = [w for w in SUSPICIOUS_PATH_WORDS if w in path]
        return {
            "type": "cloud_hosted_phishing",
            "severity": "critical",
            "detail": f"Credential-harvesting path ({', '.join(matched[:3])}) hosted on a free cloud provider ({domain})."
        }
    return None


def detect_punycode_homograph(domain):
    """Detects Internationalized Domain Name (IDN) / Punycode homograph attacks."""
    if "xn--" in domain.lower():
        try:
            decoded = domain.encode("ascii").decode("idna")
            return {
                "type": "punycode_homograph",
                "severity": "critical",
                "detail": f"Punycode homograph domain detected ({domain} decodes to '{decoded}'). Often uses lookalike foreign alphabets."
            }
        except Exception:
            return {
                "type": "punycode_homograph",
                "severity": "high",
                "detail": f"Suspicious encoded Punycode domain detected ({domain})."
            }
    return None


def analyze_domain_entropy(domain):
    """Detects high-entropy machine-generated domains (DGAs)."""
    clean = domain.split(".")[0]
    if len(clean) >= 8:
        entropy = calculate_entropy(clean)
        if entropy > 3.8:
            return {
                "type": "high_entropy_domain",
                "entropy": round(entropy, 2),
                "severity": "medium",
                "detail": f"High domain randomness/entropy ({round(entropy, 2)} bits). Typical of automated Domain Generation Algorithms (DGA)."
            }
    return None


# ==================== UCI 30-Feature Compatible Extractors ====================

def having_ip_address(url):
    domain = urlparse(url).hostname or ""
    pattern = r"^\d{1,3}(?:\.\d{1,3}){3}$"
    return -1 if re.match(pattern, domain) else 1


def url_length(url):
    n = len(url)
    if n < 54:
        return 1
    elif n <= 75:
        return 0
    return -1


def shortening_service(url):
    return -1 if re.search(SHORTENING_SERVICES, url.lower()) else 1


def having_at_symbol(url):
    return -1 if "@" in url else 1


def double_slash_redirecting(url):
    return -1 if url.rfind("//") > 7 else 1


def prefix_suffix(domain):
    return -1 if "-" in domain else 1


def having_sub_domain(domain):
    """Modernized: accounts for multi-part TLDs (.co.uk, .gov.in)."""
    _, _, subdomains, _ = get_domain_and_root("http://" + domain)
    count = len(subdomains)
    if count <= 0:
        return 1
    elif count == 1:
        return 0
    return -1


def port_check(url):
    try:
        port = urlparse(url).port
        return -1 if port and port not in (80, 443) else 1
    except ValueError:
        return -1


def https_token(domain):
    return -1 if "https" in domain.lower() else 1


def extract_url_only_features(url):
    """Extracts the 9 features recognized by the UCI URL-only fallback model."""
    url = normalize_url(url)
    domain, _, _, _ = get_domain_and_root(url)

    return [
        having_ip_address(url),
        url_length(url),
        shortening_service(url),
        having_at_symbol(url),
        double_slash_redirecting(url),
        prefix_suffix(domain),
        having_sub_domain(domain),
        port_check(url),
        https_token(domain),
    ]


def ssl_final_state(url, domain):
    if not url.lower().startswith("https"):
        return -1
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain):
                return 1
    except Exception:
        return 0


def _to_naive_dt(value):
    """Normalize WHOIS date fields (list or timezone-aware datetime) to naive UTC/local datetime."""
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.replace(tzinfo=None)
    return value if isinstance(value, datetime) else None


def domain_registration_length(w):
    try:
        expiry = _to_naive_dt(w.expiration_date)
        return 1 if expiry and (expiry - datetime.now()).days > 365 else -1
    except Exception:
        return -1


def age_of_domain(w):
    try:
        creation = _to_naive_dt(w.creation_date)
        return 1 if creation and (datetime.now() - creation).days > 180 else -1
    except Exception:
        return -1


def dns_record(w):
    return 1 if w and w.domain_name else -1


def abnormal_url(w, domain):
    try:
        _, root_domain, _, _ = get_domain_and_root("http://" + domain)
        return 1 if root_domain in str(w.domain_name).lower() else -1
    except Exception:
        return -1


def favicon(soup, domain):
    if not soup:
        return 0
    icon = soup.find("link", rel=lambda v: v and "icon" in v.lower())
    if icon and icon.get("href"):
        href = icon["href"]
        return -1 if domain not in href and href.startswith("http") else 1
    return 1


def is_external_and_untrusted(src, root_domain):
    """CDN-aware check: does src point to an untrusted external site?"""
    if not src or not src.startswith("http"):
        return False
    parsed = urlparse(src)
    src_host = (parsed.hostname or "").lower()
    if root_domain and (src_host == root_domain or src_host.endswith("." + root_domain)):
        return False
    if any(src_host == cdn or src_host.endswith("." + cdn) for cdn in KNOWN_CDNS_AND_CLOUD):
        return False
    return True


def request_url(soup, root_domain):
    if not soup:
        return 0
    tags = soup.find_all(["img", "audio", "embed", "iframe"])
    if not tags:
        return 1

    external = sum(1 for t in tags if is_external_and_untrusted(t.get("src"), root_domain))
    pct = external / len(tags)
    return 1 if pct < 0.22 else (0 if pct < 0.61 else -1)


def url_of_anchor(soup, root_domain):
    if not soup:
        return 0
    anchors = soup.find_all("a", href=True)
    if not anchors:
        return 1

    bad = 0
    for a in anchors:
        href = a["href"].strip()
        if href.startswith("#") or "javascript:" in href.lower() or href == "":
            bad += 1
        elif is_external_and_untrusted(href, root_domain):
            bad += 1

    pct = bad / len(anchors)
    return 1 if pct < 0.31 else (0 if pct < 0.67 else -1)


def links_in_tags(soup, root_domain):
    if not soup:
        return 0
    tags = soup.find_all(["meta", "script", "link"])
    total = 0
    external = 0

    for t in tags:
        src = t.get("src") or t.get("href")
        if src and src.startswith("http"):
            total += 1
            if is_external_and_untrusted(src, root_domain):
                external += 1

    if total == 0:
        return 1
    pct = external / total
    return 1 if pct < 0.17 else (0 if pct < 0.81 else -1)


def sfh(soup, root_domain):
    if not soup:
        return 0
    for f in soup.find_all("form"):
        action = f.get("action", "").strip()
        if action in ("", "about:blank"):
            return -1
        if is_external_and_untrusted(action, root_domain):
            return 0
    return 1


def submitting_to_email(soup):
    """
    Fixed: checks if any FORM action submits directly to mailto:,
    instead of searching the entire HTML document.
    """
    if not soup:
        return 0
    for f in soup.find_all("form"):
        action = (f.get("action") or "").lower()
        if "mailto:" in action:
            return -1
    return 1


def redirect_count(response):
    if not response:
        return 0
    return 0 if len(response.history) <= 1 else 1


def on_mouseover(soup):
    if not soup:
        return 0
    html = str(soup).lower()
    return -1 if "onmouseover" in html and "window.status" in html else 1


def right_click(soup):
    if not soup:
        return 0
    html = str(soup).lower().replace(" ", "")
    return -1 if "event.button==2" in html else 1


def popup_window(soup):
    if not soup:
        return 0
    html = str(soup).lower()
    return -1 if "alert(" in html and "prompt(" in html else 1


def iframe(soup):
    """
    Fixed: detects hidden/invisible overlay iframes used for clickjacking/phishing,
    while permitting standard embeds (YouTube, Maps, reCAPTCHA).
    """
    if not soup:
        return 0
    for f in soup.find_all("iframe"):
        style = (f.get("style") or "").lower().replace(" ", "")
        width = f.get("width")
        height = f.get("height")
        if (
            "display:none" in style
            or "visibility:hidden" in style
            or "opacity:0" in style
            or width in ("0", "1")
            or height in ("0", "1")
        ):
            return -1
    return 1


def extract_features(url):
    """
    Extracts the 30 features matching model.pkl expectations.
    """
    url = normalize_url(url)
    domain, root_domain, _, _ = get_domain_and_root(url)

    response = _safe_get(url)
    soup = BeautifulSoup(response.text, "html.parser") if response is not None else None

    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False

    w = None if is_ip else _safe_whois(root_domain)
    site_reachable = response is not None

    # Realistic fallbacks for dead APIs
    creation_dt = _to_naive_dt(w.creation_date) if w else None
    web_traffic_val = 1 if (creation_dt and (datetime.now() - creation_dt).days > 365) else 0
    page_rank_val = 1 if (site_reachable and url.lower().startswith("https://")) else -1

    features = [
        having_ip_address(url),
        url_length(url),
        shortening_service(url),
        having_at_symbol(url),
        double_slash_redirecting(url),
        prefix_suffix(domain),
        having_sub_domain(domain),
        ssl_final_state(url, domain),
        domain_registration_length(w),
        favicon(soup, domain),
        port_check(url),
        https_token(domain),
        request_url(soup, root_domain),
        url_of_anchor(soup, root_domain),
        links_in_tags(soup, root_domain),
        sfh(soup, root_domain),
        submitting_to_email(soup),
        abnormal_url(w, domain),
        redirect_count(response),
        on_mouseover(soup),
        right_click(soup),
        popup_window(soup),
        iframe(soup),
        age_of_domain(w),
        dns_record(w),
        web_traffic_val,
        page_rank_val,
        1,   # Google_Index
        0,   # Links_pointing_to_page
        1,   # Statistical_report
    ]

    return features, site_reachable


def get_suspicious_characteristics(url):
    """
    Extracts human-readable diagnostic indicators from the URL.
    """
    url = normalize_url(url)
    parsed = urlparse(url)
    domain, root_domain, subdomains, tld = get_domain_and_root(url)

    items = []

    try:
        if ipaddress.ip_address(domain):
            items.append("URL uses an IP address instead of domain")
    except ValueError:
        pass

    if parsed.scheme.lower() == "http":
        items.append("Insecure protocol: HTTP instead of HTTPS")

    if "@" in url:
        items.append("URL contains an '@' symbol (credential trick)")

    if "-" in domain:
        items.append("Domain contains a hyphen (frequently used in spoofing)")

    if len(url) > 75:
        items.append("Unusually long URL (>75 characters)")

    if re.search(SHORTENING_SERVICES, url.lower()):
        items.append("URL uses a URL shortening service")

    if len(subdomains) >= 2:
        items.append(f"Multiple subdomains ({len(subdomains)} levels)")

    if tld in HIGH_RISK_TLDS:
        items.append(f"High-abuse top-level domain (.{tld})")

    try:
        if parsed.port and parsed.port not in (80, 443):
            items.append(f"Non-standard port ({parsed.port})")
    except ValueError:
        items.append("Invalid or non-standard port")

    if url.rfind("//") > 7:
        items.append("Extra '//' in URL path (redirect technique)")

    matched_words = [w for w in SUSPICIOUS_PATH_WORDS if w in parsed.path.lower() or w in parsed.query.lower()]
    if matched_words:
        items.append(f"Suspicious credential/action keywords in path ({', '.join(matched_words[:3])})")

    return items
