"""
PhishGuard AI — URL/domain feature extraction.

These are lexical + structural features that don't require live network
calls (no WHOIS / DNS lookups), so the API stays fast and works offline
during a demo. This mirrors the "address bar based" + "domain based"
feature families used in published phishing-detection research.
"""
import re
import math
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "banking", "confirm",
    "signin", "webscr", "ebayisapi", "password", "suspend", "urgent",
    "billing", "invoice", "gift", "bonus", "click", "free", "prize",
    "reward", "unlock", "limited", "alert", "security", "otp", "kyc",
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorte.st",
]

# A small trust-anchor list of well-known legitimate domains used for
# typosquat / brand-impersonation comparison. In production this would be
# a much larger, continuously updated allow-list (Alexa/Tranco top N).
TRUSTED_BRANDS = [
    "google.com", "facebook.com", "amazon.com", "amazon.in", "paypal.com",
    "microsoft.com", "apple.com", "netflix.com", "instagram.com",
    "whatsapp.com", "sbi.co.in", "hdfcbank.com", "icicibank.com",
    "irctc.co.in", "uidai.gov.in", "incometax.gov.in", "flipkart.com",
    "linkedin.com", "github.com", "yahoo.com", "twitter.com", "x.com",
    "onlinesbi.sbi", "axisbank.com", "paytm.com", "phonepe.com", "gpay.com",
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * lb
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[lb]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def closest_brand(domain: str):
    """Return (brand, distance) of the nearest trusted brand domain."""
    best_brand, best_dist = None, 999
    core = domain.split(".")[0] if "." in domain else domain
    for brand in TRUSTED_BRANDS:
        brand_core = brand.split(".")[0]
        d = _levenshtein(core, brand_core)
        if d < best_dist:
            best_dist, best_brand = d, brand
    return best_brand, best_dist


def extract_features(url: str) -> dict:
    url = url.strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]
    path = parsed.path or ""
    full = url.lower()

    is_ip = bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", domain))
    brand, brand_dist = closest_brand(domain)
    is_exact_trusted = domain in TRUSTED_BRANDS or domain.replace("www.", "") in TRUSTED_BRANDS

    feats = {
        "url_length": len(url),
        "domain_length": len(domain),
        "num_dots": domain.count("."),
        "num_hyphens": domain.count("-"),
        "num_digits": sum(c.isdigit() for c in domain),
        "num_subdomains": max(domain.count(".") - 1, 0),
        "has_ip": int(is_ip),
        "has_at_symbol": int("@" in url),
        "has_https": int(parsed.scheme == "https"),
        "has_shortener": int(any(s in domain for s in SHORTENERS)),
        "suspicious_word_count": sum(1 for w in SUSPICIOUS_WORDS if w in full),
        "digit_ratio": (sum(c.isdigit() for c in domain) / len(domain)) if domain else 0,
        "hyphen_ratio": (domain.count("-") / len(domain)) if domain else 0,
        "domain_entropy": round(_entropy(domain), 3),
        "path_length": len(path),
        "brand_edit_distance": 0 if is_exact_trusted else brand_dist,
        "is_exact_trusted": int(is_exact_trusted),
        "double_slash_redirect": int(url.count("//") > 1),
    }
    feats["_domain"] = domain
    feats["_closest_brand"] = brand
    feats["_is_ip"] = is_ip
    return feats


FEATURE_ORDER = [
    "url_length", "domain_length", "num_dots", "num_hyphens", "num_digits",
    "num_subdomains", "has_ip", "has_at_symbol", "has_https", "has_shortener",
    "suspicious_word_count", "digit_ratio", "hyphen_ratio", "domain_entropy",
    "path_length", "brand_edit_distance", "is_exact_trusted", "double_slash_redirect",
]


def to_vector(feats: dict):
    return [feats[k] for k in FEATURE_ORDER]
