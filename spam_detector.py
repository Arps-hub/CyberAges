"""
Spam Email Detector — uses Claude API to classify emails as SPAM or HAM (real).
Practical 5: AI in Cybersecurity — AI defends against threats.
"""
from pydantic import BaseModel, Field
from typing import Literal, List
from llm_provider import get_provider, LLMProvider


class SpamResult(BaseModel):
    classification: Literal["SPAM", "HAM"] = Field(
        description="SPAM if the email is unwanted/phishing/scam, HAM if it's legitimate."
    )
    confidence: float = Field(description="Confidence score from 0.0 to 1.0")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    red_flags: List[str] = Field(description="List of suspicious signals found in the email")
    reasoning: str = Field(description="Short explanation of the verdict")


SYSTEM_PROMPT = """You are a cybersecurity AI assistant specialized in detecting spam,
phishing, and scam emails. Analyze the email's sender, subject, and body for signs of:
- Phishing attempts (fake links, credential harvesting)
- Financial scams (lottery, Nigerian prince, fake invoices)
- Urgency/fear tactics, suspicious attachments, spoofed senders
- Grammar/spelling mistakes typical of scams
Classify strictly as SPAM or HAM with reasoning."""


def detect_spam(email_text: str, provider: LLMProvider | None = None) -> SpamResult:
    """Classify an email as SPAM or HAM using the configured LLM provider."""
    provider = provider or get_provider()
    return provider.call_structured(
        system=SYSTEM_PROMPT,
        user=f"Analyze this email:\n\n{email_text}",
        schema=SpamResult,
    )


def print_result(email_text: str, result: SpamResult) -> None:
    preview = email_text.strip().replace("\n", " ")[:80]
    print(f"\n{'=' * 70}")
    print(f"EMAIL: {preview}...")
    print(f"{'=' * 70}")
    icon = "🚨" if result.classification == "SPAM" else "✅"
    print(f"{icon} Verdict:    {result.classification}")
    print(f"   Confidence: {result.confidence:.0%}")
    print(f"   Risk Level: {result.risk_level}")
    if result.red_flags:
        print(f"   Red Flags:")
        for flag in result.red_flags:
            print(f"     • {flag}")
    print(f"   Reason:     {result.reasoning}")


SAMPLE_EMAILS = [
    # Obvious spam
    """From: winner@lottery-intl.biz
Subject: CONGRATULATIONS!! You have WON $5,000,000!!!

Dear Lucky Winner, You have been selected from our email database to receive
FIVE MILLION DOLLARS. To claim send your bank details, SSN, and $200 processing
fee to this account immediately. ACT NOW before offer expires!!!""",

    # Phishing
    """From: security@paypa1-support.com
Subject: Urgent: Your account has been suspended

Dear Customer, Unusual activity detected. Click here to verify your identity
within 24 hours or your account will be permanently closed:
http://paypa1-verify.suspicious-link.ru/login""",

    # Legitimate
    """From: hr@company.com
Subject: Team meeting rescheduled to Friday

Hi team, Just a heads up — the weekly sync on Thursday has been moved to
Friday 10am due to the holiday. Agenda is in the usual Google Doc.
Thanks, Priya""",

    # Legitimate with a link
    """From: noreply@github.com
Subject: [ayushrpatel/project] Pull request #42 merged

Your pull request "Add spam detector" was merged into main by teammate.
View the PR: https://github.com/ayushrpatel/project/pull/42""",
]


def main():
    from dotenv import load_dotenv
    load_dotenv()
    provider = get_provider()
    print(f"🛡️  SPAM EMAIL DETECTOR  (provider: {provider.name} / {provider.model})")
    for email in SAMPLE_EMAILS:
        result = detect_spam(email, provider)
        print_result(email, result)


if __name__ == "__main__":
    main()
