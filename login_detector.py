"""
Fake vs Real Login Detector — uses Claude API to flag suspicious login attempts.
Practical 5: AI in Cybersecurity — AI detects unauthorized access patterns.
"""
from pydantic import BaseModel, Field
from typing import Literal, List
from llm_provider import get_provider, LLMProvider


class LoginAttempt(BaseModel):
    username: str
    ip_address: str
    country: str
    device: str
    time: str
    usual_country: str = Field(description="User's normal country")
    usual_device: str = Field(description="User's normal device")
    failed_attempts_last_hour: int = 0


class LoginResult(BaseModel):
    classification: Literal["REAL", "FAKE"] = Field(
        description="REAL if the login looks legitimate, FAKE if suspicious/unauthorized"
    )
    confidence: float = Field(description="Confidence score 0.0 to 1.0")
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    anomalies: List[str] = Field(description="Suspicious signals found")
    recommended_action: str
    reasoning: str


SYSTEM_PROMPT = """You are a cybersecurity AI analyzing login attempts for fraud.
Classify each attempt as REAL or FAKE. Consider:
- Geographic anomalies (login from unusual country)
- Device anomalies (new/unusual device)
- Time-of-day patterns
- Brute force signals (many failed attempts)
- Impossible travel (two logins from distant locations in short time)
Recommend actions: ALLOW, VERIFY_OTP, BLOCK, FORCE_PASSWORD_RESET."""


def detect_login(attempt: LoginAttempt, provider: LLMProvider | None = None) -> LoginResult:
    provider = provider or get_provider()
    user_prompt = f"""Analyze this login attempt:

Username:                 {attempt.username}
IP Address:               {attempt.ip_address}
Country:                  {attempt.country}
Device:                   {attempt.device}
Time:                     {attempt.time}
User's Usual Country:     {attempt.usual_country}
User's Usual Device:      {attempt.usual_device}
Failed attempts (1 hour): {attempt.failed_attempts_last_hour}

Is this a REAL user login or a FAKE/unauthorized attempt?"""

    return provider.call_structured(SYSTEM_PROMPT, user_prompt, LoginResult)


def print_result(attempt: LoginAttempt, result: LoginResult) -> None:
    print(f"\n{'=' * 70}")
    print(f"LOGIN: {attempt.username} from {attempt.country} ({attempt.ip_address})")
    print(f"{'=' * 70}")
    icon = "🚨" if result.classification == "FAKE" else "✅"
    print(f"{icon} Verdict:    {result.classification}")
    print(f"   Confidence: {result.confidence:.0%}")
    print(f"   Risk Level: {result.risk_level}")
    if result.anomalies:
        print(f"   Anomalies:")
        for a in result.anomalies:
            print(f"     • {a}")
    print(f"   Action:     {result.recommended_action}")
    print(f"   Reason:     {result.reasoning}")


SAMPLE_LOGINS = [
    LoginAttempt(
        username="ayush@email.com",
        ip_address="103.21.45.12",
        country="India",
        device="Chrome on Windows 11",
        time="2026-04-22 10:30 AM IST",
        usual_country="India",
        usual_device="Chrome on Windows 11",
        failed_attempts_last_hour=0,
    ),
    LoginAttempt(
        username="ayush@email.com",
        ip_address="185.220.101.45",
        country="Russia",
        device="Unknown Linux browser",
        time="2026-04-22 3:15 AM IST",
        usual_country="India",
        usual_device="Chrome on Windows 11",
        failed_attempts_last_hour=12,
    ),
    LoginAttempt(
        username="ayush@email.com",
        ip_address="103.21.45.12",
        country="India",
        device="Safari on iPhone (new)",
        time="2026-04-22 7:00 PM IST",
        usual_country="India",
        usual_device="Chrome on Windows 11",
        failed_attempts_last_hour=1,
    ),
    LoginAttempt(
        username="ayush@email.com",
        ip_address="41.223.76.22",
        country="Nigeria",
        device="Chrome on Android",
        time="2026-04-22 11:00 AM IST",
        usual_country="India",
        usual_device="Chrome on Windows 11",
        failed_attempts_last_hour=0,
    ),
]


def main():
    from dotenv import load_dotenv
    load_dotenv()
    provider = get_provider()
    print(f"🔐 FAKE vs REAL LOGIN DETECTOR  (provider: {provider.name} / {provider.model})")
    for attempt in SAMPLE_LOGINS:
        result = detect_login(attempt, provider)
        print_result(attempt, result)


if __name__ == "__main__":
    main()
