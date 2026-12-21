import re

FORBIDDEN_INTENT_TOKENS_EN = (
    "fraud", "misconduct", "fabricated", "falsified", "intentional", "cheating",
)
FORBIDDEN_INTENT_TOKENS_ZH = ("造假", "学术不端", "主观故意", "实锤", "篡改")


def check_lexical_neutrality(text: str) -> list[str]:
    english = [
        word for word in FORBIDDEN_INTENT_TOKENS_EN
        if re.search(r"\b" + re.escape(word) + r"\b", text, re.IGNORECASE)
    ]
    chinese = [word for word in FORBIDDEN_INTENT_TOKENS_ZH if word in text]
    return english + chinese
