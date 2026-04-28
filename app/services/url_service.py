from app.ml.predict import models_available, predict_url, get_url_feature_importance
from app.utils.feature_extractor import get_url_readable_reasons, SUSPICIOUS_WORDS
from app.core.config import settings
from urllib.parse import urlparse
import re


def score_url(url: str) -> tuple:
    """Score URL for phishing. Returns (label, confidence, reasons)."""
    
    # Check for known legitimate domains first (whitelist approach)
    if _is_legitimate_url(url):
        return ("Safe", 0.95, ["نطاق موثوق: رابط من شركة معروفة"])
    
    if models_available():
        return _ml_score(url)
    return _rule_score(url)


def _is_legitimate_url(url: str) -> bool:
    """Check if URL is from a known legitimate domain."""
    url_lower = url.lower()
    
    # Known legitimate domains
    legitimate_domains = [
        'google.com',
        'accounts.google.com',
        'myaccount.google.com',
        'microsoft.com',
        'account.microsoft.com',
        'apple.com',
        'appleid.apple.com',
        'amazon.com',
        'facebook.com',
        'twitter.com',
        'linkedin.com',
        'github.com',
        'stackoverflow.com',
        'youtube.com',
        'instagram.com'
    ]
    
    # Security-related paths that are legitimate
    security_paths = [
        '/security',
        '/account/security',
        '/settings/security',
        '/psettings/security',
        '/security-checkup',
        '/css/homepage.html'
    ]
    
    # Check if URL contains any legitimate domain
    for domain in legitimate_domains:
        if domain in url_lower:
            # Additional check for security-related content
            if any(path in url_lower for path in security_paths):
                return True
            # Or if it's just the main domain (general safe)
            elif url_lower.count('/') <= 3:  # Main domain with minimal path
                return True
    
    return False


def _ml_score(url: str) -> tuple:
    label_idx, confidence = predict_url(url)
    reasons = get_url_readable_reasons(url)

    fi = get_url_feature_importance(url)
    if fi:
        reasons.append("ML Features: " + ", ".join(fi[:3]))

    reasons = list(dict.fromkeys(reasons))

    if label_idx == 1:
        label = "Phishing" if confidence >= 0.75 else "Suspicious"
        return (label, confidence, reasons)
    return ("Safe", confidence, reasons)


def _rule_score(url: str) -> tuple:
    from app.utils.feature_extractor import FEATURE_EXPLANATIONS, SUSPICIOUS_TLDS

    parsed = urlparse(url.strip())
    host = parsed.netloc.lower()
    path = (parsed.path or "").lower()
    full = (host + path).lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    reasons = []
    score = 0.0

    checks = [
        ("@" in url, 0.25, "has_at"),
        (bool(re.search(r"(?:\d{1,3}\.){3}\d{1,3}", host)), 0.25, "has_ip"),
        (parsed.scheme.lower() != "https", 0.10, "has_https_false"),
        (tld in SUSPICIOUS_TLDS, 0.15, "tld_suspicious"),
        (host.count(".") >= 3, 0.10, "many_subdomains"),
        ("xn--" in host, 0.15, "contains_punycode"),
        (len(url) > 120, 0.10, "long_url"),
        (sum(1 for w in SUSPICIOUS_WORDS if w in full) >= 2, 0.15, "suspicious_words"),
    ]

    for condition, weight, key in checks:
        if condition:
            score += weight
            reasons.append(FEATURE_EXPLANATIONS[key])

    score = min(score, 0.99)
    if score >= settings.PHISHING_THRESHOLD:
        return ("Phishing", score, reasons)
    if score >= settings.SUSPICIOUS_THRESHOLD:
        return ("Suspicious", score, reasons)
    return ("Safe", max(0.05, score), reasons)
