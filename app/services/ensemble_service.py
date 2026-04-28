from app.core.config import settings


def combine(email_result: tuple, url_result: tuple) -> tuple:
    """Weighted ensemble: 60% email, 40% URL with high-confidence override."""
    e_label, e_conf, e_reasons = email_result
    u_label, u_conf, u_reasons = url_result

    # If either result is from whitelist (high confidence with whitelist reasons), preserve it
    whitelist_indicators = ['مرسل معتمد', 'نطاق موثوق']
    email_whitelisted = any(indicator in ' '.join(e_reasons) for indicator in whitelist_indicators)
    url_whitelisted = any(indicator in ' '.join(u_reasons) for indicator in whitelist_indicators)
    
    if email_whitelisted and e_label == "Safe":
        return ("Safe", e_conf, e_reasons)
    if url_whitelisted and u_label == "Safe":
        return ("Safe", u_conf, u_reasons)

    p = settings.EMAIL_WEIGHT * e_conf + settings.URL_WEIGHT * u_conf

    threshold = settings.HIGH_CONFIDENCE_OVERRIDE
    if e_label == "Phishing" and e_conf >= threshold:
        p = max(p, e_conf)
    if u_label == "Phishing" and u_conf >= threshold:
        p = max(p, u_conf)
    if e_label == "Phishing" and u_label == "Phishing":
        p = max(p, 0.90)

    if p >= settings.PHISHING_THRESHOLD:
        label = "Phishing"
    elif p >= settings.SUSPICIOUS_THRESHOLD:
        label = "Suspicious"
    else:
        label = "Safe"

    reasons = list(dict.fromkeys(e_reasons + u_reasons))[:8]
    return label, round(p, 4), reasons
