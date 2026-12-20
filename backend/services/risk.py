"""Explainable, deterministic demo risk assessment; never an ML claim."""
def assess_transfer(amount, sent_today_count, new_recipient):
    reasons = []
    score = 0
    if amount >= 5_000_000:
        score += 40
        reasons.append("Amount is PKR 50,000 or more")
    if sent_today_count >= 3:
        score += 35
        reasons.append("At least three earlier transfers today")
    if new_recipient:
        score += 25
        reasons.append("First transfer to this recipient")
    return {"score": score, "level": "HIGH" if score >= 60 else "MEDIUM" if score >= 35 else "LOW", "reasons": reasons}
