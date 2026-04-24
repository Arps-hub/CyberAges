"""
2FA / Login-Alert Correlator — combines the email and login detectors.

Pattern: a suspicious-login alert email + a password-reset email within a
short window is a classic account-takeover sequence. Individually each
event might be LOW/MEDIUM risk; correlated, it's CRITICAL.
"""
import re
from datetime import datetime
from email.utils import parsedate_to_datetime


LOGIN_ALERT = re.compile(
    r"(new sign[\s-]?in|new device|unusual (sign[\s-]?in|activity|login)|"
    r"security alert|someone.*signed.*in|new login)", re.I
)
RESET_MAIL = re.compile(
    r"(password reset|reset your password|recover your account|"
    r"verify.*account|2fa.*disable)", re.I
)


def _parse_date(s: str) -> datetime | None:
    try:
        return parsedate_to_datetime(s)
    except Exception:
        return None


def correlate(emails: list[dict], window_minutes: int = 30) -> list[dict]:
    """Return a list of correlated incidents (alert + reset within window)."""
    alerts, resets = [], []
    for e in emails:
        text = f"{e.get('subject','')} {e.get('body','')[:500]}"
        dt = _parse_date(e.get("date", ""))
        if not dt:
            continue
        if LOGIN_ALERT.search(text):
            alerts.append((dt, e))
        if RESET_MAIL.search(text):
            resets.append((dt, e))

    incidents = []
    for a_dt, alert in alerts:
        for r_dt, reset in resets:
            delta = abs((a_dt - r_dt).total_seconds()) / 60.0
            if delta <= window_minutes:
                incidents.append({
                    "severity": "CRITICAL",
                    "window_minutes": round(delta, 1),
                    "alert_subject": alert["subject"],
                    "alert_from": alert["from"],
                    "reset_subject": reset["subject"],
                    "reset_from": reset["from"],
                    "pattern": "Login alert + password reset in same window "
                               "→ possible account takeover in progress.",
                })
    return incidents


def print_incidents(incidents: list[dict]) -> None:
    print("\n" + "=" * 70)
    print("  2FA / LOGIN CORRELATION ANALYSIS")
    print("=" * 70)
    if not incidents:
        print("  No correlated attack sequences detected in recent emails.")
        return
    for i, inc in enumerate(incidents, 1):
        print(f"\n  [#{i}] {inc['severity']}  (within {inc['window_minutes']} min)")
        print(f"       Alert:  {inc['alert_subject'][:60]}")
        print(f"       Reset:  {inc['reset_subject'][:60]}")
        print(f"       Why:    {inc['pattern']}")
