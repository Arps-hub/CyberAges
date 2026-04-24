"""
Adversarial Override Log — every verdict + user correction is appended to
overrides.jsonl. Used to track false positives/negatives and (in a real
production system) to fine-tune prompts or a downstream classifier.
"""
import json
import os
from datetime import datetime


LOG_FILE = "overrides.jsonl"


def log_verdict(subject: str, sender: str, verdict: str, confidence: float,
                user_override: str | None = None) -> None:
    entry = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "sender": sender[:120],
        "subject": subject[:120],
        "verdict": verdict,
        "confidence": round(confidence, 3),
        "user_override": user_override,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def summary() -> dict:
    """Aggregate stats over the whole log."""
    if not os.path.exists(LOG_FILE):
        return {"total": 0}
    total = spam = ham = overrides = fp = fn = 0
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            total += 1
            if e["verdict"] == "SPAM":
                spam += 1
            elif e["verdict"] == "HAM":
                ham += 1
            if e.get("user_override"):
                overrides += 1
                if e["verdict"] == "SPAM" and e["user_override"] == "HAM":
                    fp += 1
                elif e["verdict"] == "HAM" and e["user_override"] == "SPAM":
                    fn += 1
    accuracy = ((total - overrides) / total * 100.0) if total else 0.0
    return {
        "total": total, "spam": spam, "ham": ham,
        "overrides": overrides, "false_positives": fp, "false_negatives": fn,
        "accuracy_pct": round(accuracy, 1),
    }


def print_summary() -> None:
    s = summary()
    print("\n" + "=" * 70)
    print("  ADVERSARIAL LOG SUMMARY")
    print("=" * 70)
    if s["total"] == 0:
        print("  (no verdicts logged yet)")
        return
    print(f"  Total scans:      {s['total']}")
    print(f"  SPAM verdicts:    {s['spam']}")
    print(f"  HAM verdicts:     {s['ham']}")
    print(f"  User overrides:   {s['overrides']}")
    print(f"   - False positive: {s['false_positives']}  (SPAM → actually HAM)")
    print(f"   - False negative: {s['false_negatives']}  (HAM → actually SPAM)")
    print(f"  Accuracy:         {s['accuracy_pct']}%")
