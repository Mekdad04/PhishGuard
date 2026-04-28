import re
from urllib.parse import urlparse
from typing import List

SUSPICIOUS_TLDS = frozenset({
    "zip", "mov", "click", "top", "xyz", "tk", "gq",
    "cf", "ml", "ga", "buzz", "icu", "work", "fun",
})

SUSPICIOUS_WORDS = frozenset({
    "login", "verify", "update", "secure", "account", "bank",
    "password", "confirm", "signin", "webscr", "credential",
})

URL_FEATURE_NAMES = [
    "url_length", "dot_count", "hyphen_count", "has_https", "has_ip",
    "suspicious_word_count", "has_at", "tld_suspicious", "many_subdomains",
    "contains_punycode", "has_port", "path_depth", "has_double_slash_redirect",
]

FEATURE_EXPLANATIONS = {
    "has_at": "وجود @ داخل الرابط (خدعة شائعة لإخفاء الدومين الحقيقي).",
    "has_ip": "الرابط يستخدم IP بدل دومين (مريب).",
    "has_https_false": "الرابط HTTP بدون تشفير HTTPS.",
    "tld_suspicious": "امتداد دومين مريب (TLD غير شائع للتعاملات الرسمية).",
    "many_subdomains": "عدد كبير من الـ subdomains (قد يكون تقليدًا لدومين معروف).",
    "contains_punycode": "وجود Punycode xn-- (قد يستخدم لتزوير أسماء مواقع).",
    "long_url": "طول الرابط كبير جدًا.",
    "suspicious_words": "وجود كلمات مرتبطة بتسجيل الدخول/التحقق بكثرة داخل الرابط.",
    "has_port": "استخدام منفذ غير قياسي (ليس 80 أو 443).",
    "double_slash": "وجود إعادة توجيه مريبة داخل الرابط.",
}

_IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def extract_url_features(url: str) -> List[float]:
    """Extract numerical feature vector from a URL."""
    parsed = urlparse(url.strip())
    host = parsed.netloc.lower()
    path = (parsed.path or "").lower()
    full = (host + path).lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    return [
        float(len(url)),
        float(url.count(".")),
        float(url.count("-")),
        1.0 if parsed.scheme.lower() == "https" else 0.0,
        1.0 if _IP_RE.search(host) else 0.0,
        float(sum(1 for w in SUSPICIOUS_WORDS if w in full)),
        1.0 if "@" in url else 0.0,
        1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        1.0 if host.count(".") >= 3 else 0.0,
        1.0 if "xn--" in host else 0.0,
        1.0 if parsed.port and parsed.port not in (80, 443) else 0.0,
        float(path.strip("/").count("/")) if path.strip("/") else 0.0,
        1.0 if "//" in path else 0.0,
    ]


def get_url_readable_reasons(url: str) -> List[str]:
    """Return human-readable reasons based on URL features."""
    parsed = urlparse(url.strip())
    host = parsed.netloc.lower()
    path = (parsed.path or "").lower()
    full = (host + path).lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    reasons = []

    if "@" in url:
        reasons.append(FEATURE_EXPLANATIONS["has_at"])
    if _IP_RE.search(host):
        reasons.append(FEATURE_EXPLANATIONS["has_ip"])
    if parsed.scheme.lower() != "https":
        reasons.append(FEATURE_EXPLANATIONS["has_https_false"])
    if tld in SUSPICIOUS_TLDS:
        reasons.append(FEATURE_EXPLANATIONS["tld_suspicious"])
    if host.count(".") >= 3:
        reasons.append(FEATURE_EXPLANATIONS["many_subdomains"])
    if "xn--" in host:
        reasons.append(FEATURE_EXPLANATIONS["contains_punycode"])
    if len(url) > 120:
        reasons.append(FEATURE_EXPLANATIONS["long_url"])
    if sum(1 for w in SUSPICIOUS_WORDS if w in full) >= 2:
        reasons.append(FEATURE_EXPLANATIONS["suspicious_words"])
    if parsed.port and parsed.port not in (80, 443):
        reasons.append(FEATURE_EXPLANATIONS["has_port"])
    if "//" in path:
        reasons.append(FEATURE_EXPLANATIONS["double_slash"])

    return reasons
