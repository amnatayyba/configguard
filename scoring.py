import math

WEIGHT = {"High": 15, "Medium": 8, "Low": 3, "Info": 0}


def score(findings):
    """100 = no findings. Exponential decay so a bad file lands low but never exactly 0."""
    penalty = sum(WEIGHT[f["severity"]] for f in findings)
    return round(100 * math.exp(-penalty / 70))


def grade(s):
    return "Good" if s >= 80 else "Needs work" if s >= 50 else "Unsafe"
