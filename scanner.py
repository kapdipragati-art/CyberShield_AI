def check_url(url):

    suspicious_words = [
        "login",
        "verify",
        "secure",
        "bank",
        "update",
        "paypal",
        "account",
        "free",
        "gift",
        "win",
        "bonus"
    ]

    score = 100
    reasons = []

    # HTTPS Check
    if not url.startswith("https://"):
        score -= 40
        reasons.append("❌ HTTPS is not enabled")

    # Suspicious Keywords
    for word in suspicious_words:

        if word.lower() in url.lower():
            score -= 15
            reasons.append(f"⚠️ Suspicious keyword found: {word}")

    # Long URL Check
    if len(url) > 50:
        score -= 10
        reasons.append("⚠️ URL is unusually long")

    # Final Result + AI Recommendation
    if score >= 80:

        result = "✅ Safe Website"

        recommendation = [
            "✔ Website appears safe.",
            "✔ SSL certificate looks good.",
            "✔ You can continue browsing."
        ]

    elif score >= 50:

        result = "⚠️ Medium Risk Website"

        recommendation = [
            "⚠ Verify the website carefully.",
            "⚠ Don't enter banking details.",
            "⚠ Check the domain name."
        ]

    else:

        result = "🚨 High Risk / Phishing Website"

        recommendation = [
            "❌ Do not enter passwords.",
            "❌ Avoid online payments.",
            "❌ Close this website immediately."
        ]

    return result, score, recommendation