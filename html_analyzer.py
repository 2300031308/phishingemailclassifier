def analyze_html(body):

    risk = 0
    reasons = []

    if "<form" in body.lower():
        risk += 20
        reasons.append("HTML form detected")

    if "display:none" in body.lower():
        risk += 15
        reasons.append("Hidden HTML element detected")

    if body.count("<a ") > 5:
        risk += 15
        reasons.append("Too many anchor tags")

    return min(risk, 30), reasons