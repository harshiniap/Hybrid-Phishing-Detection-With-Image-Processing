def calculate_risk(static_result, ssl_result, form_result, visual_result=None):
    score = 0
    reasons = []

    # ---------- HTTPS ----------
    if not static_result.get("https"):
        score += 15
        reasons.append("Website does not use HTTPS")

    # ---------- REDIRECTS ----------
    if static_result.get("redirect_count", 0) > 2:
        score += 10
        reasons.append("Multiple redirects detected")

    # ---------- SSL ----------
    if not ssl_result.get("ssl_available"):
        score += 25
        reasons.append("SSL certificate missing or invalid")
    else:
        if ssl_result.get("expired"):
            score += 20
            reasons.append("SSL certificate is expired")

    # ---------- LOGIN FORMS ----------
    if form_result.get("password_form_count", 0) > 0:
        score += 10
        reasons.append("Login form detected")

    if form_result.get("external_submission"):
        score += 40
        reasons.append("Credentials submitted to external domain")

    # ---------- VISUAL (CV) ----------
    if visual_result and visual_result.get("visual_available"):
        if visual_result.get("blurry"):
            score += 10
            reasons.append("Website appears visually blurry or low quality")

        if visual_result.get("low_contrast"):
            score += 8
            reasons.append("Website has unusually low visual contrast")

        if visual_result.get("mostly_empty"):
            score += 12
            reasons.append("Website layout appears mostly empty or fake")

    # ---------- FINAL VERDICT ----------
    if score >= 60:
        verdict = "PHISHING"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LEGITIMATE"

    return {
        "score": min(score, 100),
        "verdict": verdict,
        "reasons": reasons
    }
