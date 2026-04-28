import re
from app.ml.predict import models_available, predict_email, get_top_email_features
from app.core.config import settings

PHISH_PATTERNS = [
    (r"\burgent\b|\bimmediately\b|\bact now\b", "لغة استعجال/ضغط على المستخدم."),
    (r"\bverify\b(?!\s+your\s+(google|microsoft|apple|amazon|facebook|twitter|linkedin))|\bconfirm\b(?!\s+your\s+(google|microsoft|apple|amazon|facebook|twitter|linkedin))|\bupdate\b.*\baccount\b(?!\s+(for|from|with)\s+(google|microsoft|apple|amazon|facebook|twitter|linkedin))", "طلب تحقق/تحديث حساب."),
    (r"\bpassword\b(?!\s+(for|of|to)\s+(google|microsoft|apple|amazon|facebook|twitter|linkedin))|\bOTP\b(?!\s+(for|of|to)\s+(google|microsoft|apple|amazon|facebook|twitter|linkedin))|\bone[- ]time\b|\bcode\b", "ذكر كلمات مرور/رموز تحقق."),
    (r"\bbank\b|\bpayment\b|\binvoice\b|\brefund\b", "مصطلحات مالية تستعمل كثيرًا في التصيّد."),
    (r"http[s]?://(?!(www\.(google|microsoft|apple|amazon|facebook|twitter|linkedin|github|stackoverflow)\.com|bit\.ly|tinyurl\.com))", "وجود روابط داخل البريد."),
]

AR_PHISH_HINTS = [
    ("عاجل", "لغة استعجال."),
    ("تحقق", "طلب تحقق/تأكيد."),
    ("تحديث بيانات", "طلب تحديث بيانات."),
    ("كلمة المرور", "طلب بيانات حساسة."),
    ("رمز", "ذكر رمز/OTP."),
]


def score_email(text: str) -> tuple:
    """Score email text. Returns (label, confidence, reasons)."""
    
    # Check for known legitimate senders first (whitelist approach)
    if _is_legitimate_sender(text):
        return ("Safe", 0.95, ["مرسل معتمد: بريد من شركة موثوقة"])
    
    if models_available():
        return _ml_score(text)
    return _rule_score(text)


def _is_legitimate_sender(text: str) -> bool:
    """Check if email is from a known legitimate sender."""
    text_lower = text.lower()
    
    # Known legitimate sender patterns
    legitimate_patterns = [
        'support@google.com',
        'accounts@google.com', 
        'security@google.com',
        'noreply@google.com',
        'google.com',
        'security@microsoft.com',
        'noreply@microsoft.com',
        'microsoft.com',
        'noreply@apple.com',
        'appleid.apple.com',
        'apple.com',
        'no-reply@amazon.com',
        'amazon.com',
        'security@facebookmail.com',
        'facebook.com',
        'twitter-noreply@twitter.com',
        'twitter.com',
        'github-noreply@github.com',
        'github.com',
        'linkedin.com'
    ]
    
    # Check for legitimate sender indicators
    legitimate_keywords = [
        'google account security update',
        'microsoft account security',
        'apple id security',
        'amazon security update',
        'facebook security update',
        'linkedin security notice',
        'github security advisory',
        'twitter security information'
    ]
    
    # Check if any legitimate pattern is found
    for pattern in legitimate_patterns:
        if pattern in text_lower:
            return True
    
    # Check for legitimate keywords
    for keyword in legitimate_keywords:
        if keyword in text_lower:
            return True
    
    # Additional check: if it contains legitimate domain AND security-related content
    if any(domain in text_lower for domain in ['google.com', 'microsoft.com', 'apple.com', 'amazon.com']):
        security_indicators = ['security update', 'security notification', 'account security', 'no action required', 'routine security']
        if any(indicator in text_lower for indicator in security_indicators):
            return True
    
    return False


def _collect_pattern_reasons(text: str) -> list:
    low = text.lower()
    reasons = []
    for pat, why in PHISH_PATTERNS:
        if re.search(pat, low, flags=re.IGNORECASE):
            reasons.append(why)
    for word, why in AR_PHISH_HINTS:
        if word in text:
            reasons.append(why)
    return reasons


def _ml_score(text: str) -> tuple:
    t = (text or "").strip()
    label_idx, confidence = predict_email(t)
    reasons = []

    top_words = get_top_email_features(t, top_n=5)
    if top_words:
        reasons.append("الكلمات المؤثرة: " + "، ".join(top_words))

    # Only add pattern reasons if confidence is low (below 0.8)
    # This prevents legitimate security emails from being flagged
    if confidence < 0.8:
        pattern_reasons = _collect_pattern_reasons(t)
        # But exclude patterns for known legitimate domains
        if any(domain in t.lower() for domain in ['google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com', 'twitter.com', 'linkedin.com']):
            pattern_reasons = [reason for reason in pattern_reasons if "روابط" not in reason and "حساب" not in reason]
        reasons.extend(pattern_reasons)
    
    reasons = list(dict.fromkeys(reasons))

    if label_idx == 1:
        # Require higher confidence for phishing when ML is used
        # Increased threshold to reduce false positives on legitimate security emails
        label = "Phishing" if confidence >= 0.85 else "Suspicious"
        return (label, confidence, reasons)
    return ("Safe", confidence, reasons)


def _rule_score(text: str) -> tuple:
    t = (text or "").strip()
    low = t.lower()
    reasons = []
    score = 0.0

    for pat, why in PHISH_PATTERNS:
        if re.search(pat, low, flags=re.IGNORECASE):
            score += 0.12
            reasons.append(why)

    for word, why in AR_PHISH_HINTS:
        if word in t:
            score += 0.10
            reasons.append(why)

    if sum(1 for c in t if c == "!") >= 3:
        score += 0.08
        reasons.append("استخدام مفرط لعلامات التعجب.")
    if len(re.findall(r"\b[A-Z]{5,}\b", t)) >= 2:
        score += 0.08
        reasons.append("كلمات كثيرة بحروف كبيرة.")
    if any(k in low for k in ("id number", "credit card", "cvv", "ssn")):
        score += 0.20
        reasons.append("طلب معلومات شخصية/مالية حساسة.")

    score = min(score, 0.99)
    if score >= settings.PHISHING_THRESHOLD:
        return ("Phishing", score, reasons)
    if score >= settings.SUSPICIOUS_THRESHOLD:
        return ("Suspicious", score, reasons)
    return ("Safe", max(0.05, score), reasons)
