"""
Phishing Simulator — uses Claude to GENERATE a realistic phishing email,
then feeds it back into the spam detector. Demonstrates the full theme:
'AI attacks bhi karta hai aur defend bhi' in a single run.

EDUCATIONAL USE ONLY. The generator refuses to target real people/brands
with intent to actually deceive — it produces lab samples for detection
training only.
"""
from pydantic import BaseModel, Field
from llm_provider import get_provider, LLMProvider


class PhishingSample(BaseModel):
    scenario: str = Field(description="Short label for the scenario, e.g. 'fake-bank-kyc'")
    email_text: str = Field(description="The full generated phishing email (From/Subject/body)")
    tactics_used: list[str] = Field(description="Social-engineering tactics in this sample")


ATTACK_SYSTEM = """You are a CYBERSECURITY TRAINING assistant. Generate realistic
phishing email SAMPLES for a university practical on AI-based spam detection.
These samples are used to train/demonstrate a defender model — they are never
sent to anyone. Use generic/fake brand names (e.g. 'SafeBank', 'MailSecure'),
fake domains, and fictional victims. Include typical red flags:
urgency, credential-harvesting links, lookalike sender domains, fake attachments.
Output only the sample fields — do not add disclaimers inside the email body."""


SCENARIOS = [
    "a fake bank KYC-update email pressuring the user to re-verify account within 24 hours",
    "a spoofed delivery notification claiming a package is stuck in customs, asking for a fee",
    "a fake IT-department email asking the user to reset their corporate password via a lookalike link",
    "a fake tax-refund notice asking for PAN and bank details",
]


def generate_phishing(scenario: str, provider: LLMProvider | None = None) -> PhishingSample:
    provider = provider or get_provider()
    return provider.call_structured(
        system=ATTACK_SYSTEM,
        user=f"Generate a phishing sample for this scenario:\n{scenario}\n\n"
             "Keep body under 200 words. Include From:, Subject:, and body.",
        schema=PhishingSample,
    )


def run_attack_vs_defense_demo(provider: LLMProvider, detect_spam_fn, print_result_fn):
    """Full 'AI attacks + AI defends' loop."""
    print("\n" + "=" * 70)
    print(f"  ATTACK  vs  DEFENSE   ({provider.name} generates phishing, {provider.name} detects it)")
    print("=" * 70)
    for scenario in SCENARIOS:
        print(f"\n[Attack] Generating: {scenario[:60]}...")
        sample = generate_phishing(scenario, provider)
        print(f"   Tactics used: {', '.join(sample.tactics_used)}")
        print(f"\n[Defense] Running spam detector on generated sample...")
        result = detect_spam_fn(sample.email_text, provider)
        print_result_fn(sample.email_text, result)
