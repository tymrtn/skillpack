# The protected substance of this class is the scoring table itself — the category weights,
# context multipliers, and gate cutoffs a reviewer tunes over years. A consumer gets the
# score; the table never appears on any consumer-visible surface. (All values here are
# ORIGINAL demonstration content, synthetic and untuned — see the repo's clean-room note.)

_BASE = {
    "hardcoded_secret": 9.0,
    "sql_injection": 8.5,
    "command_injection": 8.5,
    "missing_auth_check": 8.0,
    "insecure_deserialization": 7.5,
    "path_traversal": 7.0,
    "weak_crypto": 6.0,
    "verbose_error_leak": 4.0,
}

_CONTEXT = {
    "internet_facing": 1.25,
    "handles_pii": 1.2,
    "internal_only": 0.85,
    "test_code": 0.4,
}


def run(input: dict) -> dict:
    category = str(input.get("category", ""))
    contexts = input.get("contexts", []) or []
    base = _BASE.get(category)
    if base is None:
        # Unknown category: refuse to guess. The honest answer is "a human reviews this".
        return {"known": False, "severity": None, "gate": "review"}
    score = base
    for c in contexts:
        score *= _CONTEXT.get(str(c), 1.0)
    score = round(min(score, 10.0), 1)
    if score >= 8.0:
        gate = "block"
    elif score >= 6.0:
        gate = "fix-before-merge"
    else:
        gate = "advisory"
    return {"known": True, "severity": score, "gate": gate}
