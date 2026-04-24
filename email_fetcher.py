"""
Gmail IMAP fetcher — connects to your real inbox, fetches emails,
parses subject/sender/body for spam detection.
"""
import imaplib
import email
import re
from email.header import decode_header


# Provider registry — auto-detect IMAP server from email domain.
PROVIDERS = {
    "gmail.com":       ("imap.gmail.com",     993, "[Gmail]/Spam"),
    "googlemail.com":  ("imap.gmail.com",     993, "[Gmail]/Spam"),
    "outlook.com":     ("outlook.office365.com", 993, "Junk"),
    "hotmail.com":     ("outlook.office365.com", 993, "Junk"),
    "live.com":        ("outlook.office365.com", 993, "Junk"),
    "office365.com":   ("outlook.office365.com", 993, "Junk"),
    "yahoo.com":       ("imap.mail.yahoo.com", 993, "Bulk Mail"),
    "yahoo.co.in":     ("imap.mail.yahoo.com", 993, "Bulk Mail"),
    "icloud.com":      ("imap.mail.me.com",   993, "Junk"),
    "me.com":          ("imap.mail.me.com",   993, "Junk"),
    "aol.com":         ("imap.aol.com",       993, "Spam"),
    "zoho.com":        ("imap.zoho.com",      993, "Spam"),
}


def resolve_provider(email_address: str):
    """Returns (host, port, spam_folder) for the given email address."""
    domain = email_address.rsplit("@", 1)[-1].lower()
    return PROVIDERS.get(domain, ("imap.gmail.com", 993, "[Gmail]/Spam"))


def _decode(value):
    if not value:
        return ""
    parts = decode_header(value)
    decoded = []
    for part, charset in parts:
        if isinstance(part, bytes):
            decoded.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            decoded.append(part)
    return " ".join(decoded)


def _get_body(msg):
    """Extract plain-text body from email message."""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain" and "attachment" not in str(part.get("Content-Disposition")):
                payload = part.get_payload(decode=True)
                if payload:
                    return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            return payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
    return "(no plain-text body)"


def connect(email_address: str, app_password: str):
    """Auto-detects provider from email domain and returns (mail, spam_folder)."""
    host, port, spam_folder = resolve_provider(email_address)
    mail = imaplib.IMAP4_SSL(host, port)
    mail.login(email_address, app_password)
    return mail, spam_folder


def move_to_spam(mail: imaplib.IMAP4_SSL, seq_id: str, spam_folder: str) -> bool:
    """Move a message (by sequence id) to the provider's spam/junk folder."""
    try:
        mail.select("INBOX")
        mail.copy(seq_id, spam_folder)
        mail.store(seq_id, "+FLAGS", "(\\Deleted)")
        mail.expunge()
        return True
    except Exception:
        return False


def fetch_login_alerts(mail: imaplib.IMAP4_SSL, limit: int = 30) -> list[dict]:
    """Fetch recent security/login-alert emails (new sign-in, unusual activity)."""
    mail.select("INBOX")
    queries = [
        'SUBJECT "sign-in"', 'SUBJECT "sign in"', 'SUBJECT "new device"',
        'SUBJECT "unusual activity"', 'SUBJECT "security alert"',
        'FROM "no-reply@accounts.google.com"',
    ]
    seen_uids = set()
    results = []
    for q in queries:
        try:
            _, data = mail.search(None, q)
        except Exception:
            continue
        for uid in reversed(data[0].split()[-limit:]):
            if uid in seen_uids:
                continue
            seen_uids.add(uid)
            _, msg_data = mail.fetch(uid, "(RFC822)")
            msg = email.message_from_bytes(msg_data[0][1])
            results.append({
                "uid": uid.decode(),
                "from": _decode(msg.get("From", "")),
                "subject": _decode(msg.get("Subject", "(no subject)")),
                "date": _decode(msg.get("Date", "")),
                "body": _get_body(msg),
            })
    return results[:limit]


def fetch_latest(mail: imaplib.IMAP4_SSL, count: int = 10) -> list[dict]:
    """Fetch the latest `count` emails from INBOX."""
    mail.select("INBOX")
    _, data = mail.search(None, "ALL")
    ids = data[0].split()
    latest_ids = ids[-count:] if len(ids) >= count else ids
    latest_ids = list(reversed(latest_ids))  # newest first

    emails = []
    for uid in latest_ids:
        _, msg_data = mail.fetch(uid, "(RFC822)")
        msg = email.message_from_bytes(msg_data[0][1])
        emails.append({
            "uid": uid.decode(),
            "from": _decode(msg.get("From", "")),
            "subject": _decode(msg.get("Subject", "(no subject)")),
            "date": _decode(msg.get("Date", "")),
            "body": _get_body(msg),
        })
    return emails


def search_emails(mail: imaplib.IMAP4_SSL, query: str) -> list[dict]:
    """Search inbox by subject or sender (case-insensitive substring)."""
    mail.select("INBOX")

    results = []
    for criterion in [f'SUBJECT "{query}"', f'FROM "{query}"']:
        _, data = mail.search(None, criterion)
        ids = data[0].split()
        for uid in reversed(ids[-20:]):  # cap at 20
            _, msg_data = mail.fetch(uid, "(RFC822)")
            msg = email.message_from_bytes(msg_data[0][1])
            entry = {
                "uid": uid.decode(),
                "from": _decode(msg.get("From", "")),
                "subject": _decode(msg.get("Subject", "(no subject)")),
                "date": _decode(msg.get("Date", "")),
                "body": _get_body(msg),
            }
            if entry not in results:
                results.append(entry)

    return results


# ---------------------------------------------------------------------
# Sanitization — redact secrets BEFORE sending to Claude API.
# The IMAP credentials themselves never touch Anthropic (they only go
# to imap.gmail.com). But email bodies can contain OTPs, password-reset
# tokens, card numbers, bearer tokens — these get redacted here.
# ---------------------------------------------------------------------

_REDACTIONS = [
    # OTP / PIN / verification code (6-8 digits near keyword)
    (re.compile(r"\b(otp|pin|code|verification code|passcode)[\s:=-]*\d{4,10}\b", re.I),
     r"\1: [REDACTED-OTP]"),
    # "password: xxx" / "pwd: xxx"
    (re.compile(r"\b(password|pwd|passphrase)[\s:=-]+\S+", re.I),
     r"\1: [REDACTED-PASSWORD]"),
    # Bearer tokens / API keys (long alnum strings after keyword)
    (re.compile(r"\b(api[_-]?key|secret|token|bearer)[\s:=-]+[A-Za-z0-9_\-\.]{8,}", re.I),
     r"\1: [REDACTED-TOKEN]"),
    # Credit card numbers (13-19 digits, optionally separated)
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
     "[REDACTED-CARD]"),
    # CVV
    (re.compile(r"\b(cvv|cvc|cvv2)[\s:=-]*\d{3,4}\b", re.I),
     r"\1: [REDACTED-CVV]"),
    # Indian Aadhaar (12 digits grouped)
    (re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
     "[REDACTED-AADHAAR]"),
    # SSN
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
     "[REDACTED-SSN]"),
    # Bank account / IFSC-ish long numbers after "account"
    (re.compile(r"\b(account|acct|a/c)[\s#:.-]*\d{6,}", re.I),
     r"\1: [REDACTED-ACCOUNT]"),
    # JWT-style tokens
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"),
     "[REDACTED-JWT]"),
    # Password-reset / magic-link query params
    (re.compile(r"([?&](?:token|code|key|auth|reset|otp)=)[^\s&]+", re.I),
     r"\1[REDACTED]"),
]

# Subjects/senders that typically carry secrets — truncate body heavily.
_SENSITIVE_SUBJECT_HINTS = re.compile(
    r"(otp|verification code|reset.*password|one[\s-]?time|security code|2fa|two[\s-]?factor)",
    re.I,
)


def sanitize_for_ai(text: str) -> str:
    """Redact secrets from email text before sending to Claude."""
    cleaned = text
    for pattern, replacement in _REDACTIONS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def format_email_text(e: dict, *, max_body: int = 2000) -> str:
    """Build a sanitized plain-text representation for spam detection.

    - Redacts OTPs, passwords, tokens, card numbers, etc.
    - Truncates body to avoid leaking long secret blobs.
    - Extra-aggressive truncation if subject looks like an OTP mail.
    """
    body = e["body"] or ""
    if _SENSITIVE_SUBJECT_HINTS.search(e["subject"] or ""):
        body = body[:400]  # sensitive mails: keep only a preview
    else:
        body = body[:max_body]

    safe_body = sanitize_for_ai(body)
    safe_subject = sanitize_for_ai(e["subject"] or "")

    return (
        f"From: {e['from']}\n"
        f"Subject: {safe_subject}\n"
        f"Date: {e['date']}\n\n"
        f"{safe_body}"
    )
