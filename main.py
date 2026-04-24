"""
CyberAegis  —  AI-Powered Email & Access Defense
Practical 5: AI in Cybersecurity.

Features:
  - Multi-provider IMAP (Gmail / Outlook / Yahoo / iCloud / Zoho / AOL)
  - Auto-scan latest 10 emails on startup
  - Confidence-threshold routing (auto-move HIGH-confidence spam → Spam folder)
  - Phishing simulator: Claude generates phishing, Claude detects it
  - 2FA / login-alert correlator (account-takeover pattern detection)
  - Adversarial override log (user corrections → accuracy stats)
  - Sanitized payloads: OTPs / passwords / cards are REDACTED before API call
"""
import os
import sys
from pathlib import Path
from dotenv import load_dotenv

from setup_wizard import ensure_configured
from llm_provider import get_provider
from spam_detector import detect_spam, print_result as print_spam
from login_detector import SAMPLE_LOGINS, detect_login, print_result as print_login
from email_fetcher import (
    connect, fetch_latest, search_emails, fetch_login_alerts,
    format_email_text, move_to_spam, resolve_provider,
)
from phishing_generator import run_attack_vs_defense_demo
from correlator import correlate, print_incidents
from override_log import log_verdict, print_summary


BANNER = r"""
  _____       _               _____         _
 / ____|     | |             / ____|       (_)
| |    _   _| |__   ___ _ __| |  __  ___    _ ___
| |   | | | | '_ \ / _ \ '__| | |_ |/ _ \  | / __|
| |___| |_| | |_) |  __/ |  | |__| |  __/  | \__ \
 \_____\__, |_.__/ \___|_|   \_____|\___|  |_|___/
        __/ |
       |___/    AI-Powered Email & Access Defense  (Claude Opus 4.7)
"""


MENU = """
======================================================================
  1. Re-scan latest 10 emails (with auto-routing)
  2. Search email & scan
  3. ATTACK vs DEFENSE demo  (Claude generates phishing + detects it)
  4. 2FA / Login correlator  (scan alerts + reset mails)
  5. Fake vs Real Login demo
  6. Paste custom email
  7. Show accuracy stats  (adversarial log summary)
  0. Exit
======================================================================"""


# Confidence thresholds for auto-routing
AUTO_MOVE_THRESHOLD = 0.90     # SPAM at >= 90% confidence → auto-move
REVIEW_THRESHOLD    = 0.60     # SPAM at 60-90% → warn user


def show_inbox_summary(emails: list[dict]) -> None:
    print("\n" + "=" * 70)
    print(f"  INBOX — Latest {len(emails)} Emails")
    print("=" * 70)
    for i, e in enumerate(emails, 1):
        sender = (e["from"] or "")[:35].ljust(36)
        subject = (e["subject"] or "")[:30].ljust(31)
        print(f"  [{i:2}]  {sender}  {subject}  {(e['date'] or '')[:16]}")
    print("=" * 70)


def route_verdict(email_obj: dict, result, mail, spam_folder: str) -> str:
    """Apply confidence-threshold routing. Returns the action taken."""
    if result.classification != "SPAM":
        return "KEEP"
    if result.confidence >= AUTO_MOVE_THRESHOLD:
        ok = move_to_spam(mail, email_obj["uid"], spam_folder)
        return f"AUTO-MOVED → {spam_folder}" if ok else "MOVE-FAILED"
    if result.confidence >= REVIEW_THRESHOLD:
        ans = input(f"   >> Confidence {result.confidence:.0%} — move to Spam? [y/N]: ").strip().lower()
        if ans == "y":
            return f"MOVED → {spam_folder}" if move_to_spam(mail, email_obj["uid"], spam_folder) else "MOVE-FAILED"
        return "KEPT (user)"
    return "KEPT (low confidence)"


def ask_user_override(result) -> str | None:
    ans = input("   >> Was this verdict correct? [y/N/skip]: ").strip().lower()
    if ans == "y":
        return None
    if ans in ("n", "no"):
        return "HAM" if result.classification == "SPAM" else "SPAM"
    return None


def scan_and_route(emails: list[dict], provider, mail, spam_folder: str) -> None:
    if not emails:
        print("No emails to scan.")
        return
    print(f"\nScanning {len(emails)} email(s) via {provider.name} (credentials NOT sent)...\n")
    counts = {"SPAM": 0, "HAM": 0}
    for e in emails:
        text = format_email_text(e)  # sanitized
        try:
            result = detect_spam(text, provider)
        except Exception as err:
            print(f"\n[!] Skipped '{e['subject'][:50]}' — API error: {err.__class__.__name__}: {str(err)[:120]}")
            continue
        print_spam(text, result)
        counts[result.classification] = counts.get(result.classification, 0) + 1
        action = route_verdict(e, result, mail, spam_folder)
        print(f"   Action:     {action}")
        override = ask_user_override(result)
        log_verdict(e["subject"], e["from"], result.classification, result.confidence, override)
    print(f"\n  Summary:  ✅ HAM={counts.get('HAM',0)}   🚨 SPAM={counts.get('SPAM',0)}")


def search_and_scan(mail, provider, spam_folder: str) -> None:
    query = input("Search by subject or sender: ").strip()
    if not query:
        return
    results = search_emails(mail, query)
    print(f"Found {len(results)} email(s).")
    scan_and_route(results, provider, mail, spam_folder)


def run_login_demo(provider) -> None:
    print("\n>>> FAKE vs REAL LOGIN DETECTOR <<<")
    for attempt in SAMPLE_LOGINS:
        print_login(attempt, detect_login(attempt, provider))


def run_correlator(mail) -> None:
    print("Fetching recent login-alert and reset emails...")
    alerts = fetch_login_alerts(mail, limit=30)
    print(f"Collected {len(alerts)} security-related emails.")
    incidents = correlate(alerts, window_minutes=30)
    print_incidents(incidents)


def custom_email(provider) -> None:
    print("Paste email text. End with a line containing only '.' :")
    lines = []
    while True:
        line = input()
        if line.strip() == ".":
            break
        lines.append(line)
    text = "\n".join(lines)
    if text.strip():
        result = detect_spam(text, provider)
        print_spam(text, result)
        log_verdict("(custom)", "(custom)", result.classification, result.confidence, None)


def main() -> None:
    print(BANNER)
    ensure_configured(Path(".env"))   # first-run wizard if .env missing
    load_dotenv()

    email_address = os.getenv("EMAIL_ADDRESS")
    app_password = os.getenv("EMAIL_APP_PASSWORD")

    if not email_address or not app_password:
        print("[!] EMAIL_ADDRESS / EMAIL_APP_PASSWORD not set in .env")
        print("    Delete .env and re-run to launch the setup wizard.")
        sys.exit(1)

    # Initialize LLM provider based on LLM_PROVIDER env var
    try:
        provider = get_provider()
    except Exception as e:
        print(f"[!] LLM provider init failed: {e}")
        print("    Check your API key / provider name in .env")
        sys.exit(1)
    print(f"AI brain:          {provider.name}  ({provider.model})")

    host, _, spam_folder = resolve_provider(email_address)
    print(f"Email provider:    {host}   (spam folder: {spam_folder})")
    print(f"Connecting as {email_address}...")

    try:
        mail, spam_folder = connect(email_address, app_password)
    except Exception as e:
        print(f"[!] IMAP login failed: {e}")
        sys.exit(1)

    print("Fetching latest 10 emails...")
    emails = fetch_latest(mail, count=10)
    show_inbox_summary(emails)

    # Auto-scan on load (seamless context on startup)
    print("\n[Auto-scan] Classifying latest inbox...")
    scan_and_route(emails, provider, mail, spam_folder)

    try:
        while True:
            print(MENU)
            try:
                choice = input("Choose [0-7]: ").strip()
            except KeyboardInterrupt:
                print("\n(interrupted — returning to menu)")
                continue
            try:
                if choice == "1":
                    emails = fetch_latest(mail, count=10)
                    show_inbox_summary(emails)
                    scan_and_route(emails, provider, mail, spam_folder)
                elif choice == "2":
                    search_and_scan(mail, provider, spam_folder)
                elif choice == "3":
                    from spam_detector import detect_spam, print_result
                    run_attack_vs_defense_demo(provider, detect_spam, print_result)
                elif choice == "4":
                    run_correlator(mail)
                elif choice == "5":
                    run_login_demo(provider)
                elif choice == "6":
                    custom_email(provider)
                elif choice == "7":
                    print_summary()
                elif choice == "0":
                    print("Logging out. Stay safe!")
                    try: mail.logout()
                    except Exception: pass
                    break
                else:
                    print("Invalid choice.")
            except KeyboardInterrupt:
                print("\n(interrupted — returning to menu)")
    except KeyboardInterrupt:
        print("\n\nExiting...")


if __name__ == "__main__":
    main()
