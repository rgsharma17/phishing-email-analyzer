"""Run every check and set a review priority."""
from .checks import CHECKS, NotApplicable, NotChecked

FLAGGED, CLEAR = "FLAGGED", "CLEAR"
NOT_CHECKED, NOT_APPLICABLE = "NOT CHECKED", "NOT APPLICABLE"


def evaluate(indicators, message, settings):
    results = []
    for indicator in indicators:
        evidence, note = [], ""
        try:
            evidence = CHECKS[indicator["id"]](message, settings)
            status = FLAGGED if evidence else CLEAR
        except NotApplicable as reason:
            status, note = NOT_APPLICABLE, str(reason)
        except NotChecked as reason:
            status, note = NOT_CHECKED, str(reason)
        except Exception as error:  # hostile emails can break parsing; never call that clear
            status, note = NOT_CHECKED, f"the email could not be read here ({type(error).__name__})"
        results.append({"indicator": indicator, "status": status, "evidence": evidence, "note": note})
    return results


def priority(results):
    flagged = {r["indicator"]["severity"] for r in results if r["status"] == FLAGGED}
    for level in ("High", "Medium", "Low"):
        if level in flagged:
            return level
    if any(r["status"] == NOT_CHECKED for r in results):
        return "Undetermined"
    return "None raised"
