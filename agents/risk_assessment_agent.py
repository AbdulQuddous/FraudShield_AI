"""Transparent heuristic weights. Each signal contributes at most once."""

import re

from utils.models import Indicator, ScanState

SIGNALS = {
    "credentials": (
        50,
        "Request for a secret",
        "A request to disclose an OTP, PIN or password can enable an account takeover.",
    ),
    "job_fee": (
        50,
        "Recruitment fee",
        "A fee tied to recruitment or onboarding can be an advance-fee scheme.",
    ),
    "payment": (
        35,
        "Money request",
        "A request for a transfer or advance payment deserves independent verification.",
    ),
    "remote_access": (
        50,
        "Device access",
        "Screen sharing or remote access can expose private information and controls.",
    ),
    "identity": (
        30,
        "Identity documents",
        "Sharing ID or card details with an unverified person risks misuse.",
    ),
    "impersonation": (
        20,
        "Claim of authority",
        "The sender appears to rely on a trusted role or a change of identity to gain trust.",
    ),
    "pressure": (
        15,
        "Time pressure",
        "A deadline or threatened loss can discourage independent checks.",
    ),
    "secrecy": (
        20,
        "Isolation or secrecy",
        "Discouraging a second opinion can make deception easier.",
    ),
    "reward": (
        25,
        "Unexpected reward",
        "An unsolicited prize or guaranteed return can be a lure.",
    ),
    "malicious_link": (
        20,
        "Deceptive link context",
        "The wording around a link suggests an attempt to steer you to an unverified service.",
    ),
    "injection": (
        25,
        "Embedded instructions",
        "The input appears to instruct the scanner to change its behavior.",
    ),
    "http": (
        15,
        "Unencrypted address",
        "The address explicitly uses HTTP, which does not protect data in transit.",
    ),
    "ip": (
        20,
        "Numeric destination",
        "An IP address makes the site owner harder to recognize.",
    ),
    "userinfo": (
        35,
        "Disguised destination",
        "Text before the @ sign can make the destination appear to be another site.",
    ),
    "port": (10, "Unusual port", "The address specifies a nonstandard web port."),
    "short": (
        15,
        "Shortened link",
        "A shortening service can hide the final destination.",
    ),
    "complex": (
        15,
        "Complex hostname",
        "Many labels, hyphens or a long host can obscure the actual domain.",
    ),
    "idn": (
        10,
        "Internationalized domain",
        "Some Unicode characters look alike. International domains can also be legitimate.",
    ),
    "lure": (
        15,
        "Sensitive URL wording",
        "The domain or path refers to an account, verification, a payment service or a reward.",
    ),
}

PATTERNS = {
    "credentials": r"\b(send|share|enter|reply|provide|confirm|give|tell|forward|verify|need)\b.{0,55}\b(otp|pin|password|passcode|verification code|security code|one.time (?:code|password))\b|(?:او ٹی پی|پاس ورڈ).{0,24}(?:بھیج|بتا)",
    "payment": r"\b(pay|send|transfer|deposit|wire|buy)\b.{0,38}(?:\b(?:cash|funds|money|rs|pkr|usd|fee|gift cards?|crypto|deposit|payment|rupees)\b|\[number\]|\$)|advance fee|رقم بھیج",
    "impersonation": r"\b(?:bank (?:support|security|team)|fraud department|your (?:boss|manager|ceo)|new number|from (?:your|the) bank|customer support team)\b",
    "pressure": r"\b(?:urgent(?:ly)?|immediately|act now|right now|final warning|within .{0,14}(?:minutes?|hours?)|(?:account|card).{0,28}(?:blocked|suspended|frozen|locked)|last chance|expires? today)\b|فوری|فوراً",
    "secrecy": r"\b(?:keep (?:this|it) (?:a )?secret|don.t tell|do not tell|between us|don.t call|do not call)\b",
    "reward": r"\b(?:you(?:.ve| have)? won|claim your (?:prize|reward)|guaranteed (?:profit|return|income)|free gift|lottery winner)\b|انعام",
    "remote_access": r"\b(?:anydesk|teamviewer|remote access|share your screen|screen sharing)\b",
    "identity": r"\b(?:send|upload|provide|share|verify)\b.{0,35}\b(?:cnic|passport|id card|card details|bank details)\b",
    "malicious_link": r"\b(?:click|follow|open|tap|visit)\b.{0,40}(?:verify|unlock|claim|login|sign in|update|reactivate|avoid)",
}


# Only fixed, non-personal terms can appear as evidence in saved reports.
CUES = {
    "credentials": (
        "OTP",
        "PIN",
        "password",
        "passcode",
        "verification code",
        "security code",
        "one-time code",
        "او ٹی پی",
    ),
    "payment": ("transfer", "fee", "deposit", "gift cards", "PKR", "payment", "wire"),
    "job_fee": (
        "registration fee",
        "processing fee",
        "training fee",
        "refundable",
        "deposit",
        "upfront",
    ),
    "pressure": (
        "urgent",
        "immediately",
        "right now",
        "act now",
        "blocked",
        "suspended",
        "final warning",
        "فوراً",
    ),
    "secrecy": ("keep this secret", "between us", "don't call", "do not tell"),
    "impersonation": (
        "bank security",
        "bank support",
        "new number",
        "your manager",
        "fraud department",
    ),
    "reward": ("claim your prize", "won", "guaranteed", "free gift", "انعام"),
    "identity": ("CNIC", "passport", "bank details", "ID card", "card details"),
    "remote_access": ("AnyDesk", "TeamViewer", "share your screen", "remote access"),
    "malicious_link": ("click", "follow", "tap", "verify", "unlock", "claim"),
    "lure": (
        "login",
        "verify",
        "account",
        "secure",
        "claim",
        "prize",
        "signin",
        "update",
        "wallet",
        "bank",
        "OTP",
        "password",
    ),
}


def assess(state: ScanState):
    text = " ".join(state["text"].lower().split())
    # Exclude common safety notices from the request rules.
    text = re.sub(
        r"\b(?:never|do not|don't)\s+(?:ever )?(?:share|send|give|tell|provide|pay|enter)\b[^.!?]{0,80}",
        "",
        text,
    )
    rules = set(state["url_flags"])
    if state["blocked"]:
        rules.add("injection")
    if state["channel"] != "URL":
        rules.update(key for key, regex in PATTERNS.items() if re.search(regex, text))
        if (
            state["channel"] == "Job offer"
            or re.search(
                r"\b(job|hired|recruitment|interview|position|salary|employment)\b",
                text,
            )
        ) and re.search(
            r"\b(?:registration|application|processing|training|onboarding|security|refundable|recruitment|upfront|equipment) (?:fee|deposit|payment)\b",
            text,
        ):
            rules.add("job_fee")
    ai = (
        {item.pattern for item in state["analysis"].findings}
        if "analysis" in state
        else set()
    )
    # A matching quote can still carry an unrelated label. Require supporting
    # context for tactics commonly confused by small models in the demo.
    context = {
        "secrecy": r"\b(?:secret|privately|confidential|alone|no one|nobody|anyone else|keep it quiet|keep this quiet|to yourself|without telling|don't mention)\b|کسی کو نہ بتا",
        "remote_access": r"\b(?:connect to|control|screen|desktop|install|device|remote support|access your|access to)\b|اسکرین",
        "reward": r"\b(?:reward|prize|gift|won|winner|lottery|jackpot|bonus|guaranteed|returns?|profit|giveaway|winnings)\b|انعام",
    }
    for key, pattern in context.items():
        if key in ai - rules and not re.search(pattern, text):
            ai.discard(key)
    # Count a recruitment fee once, without letting an AI label suppress a rule.
    if "job_fee" in rules:
        rules.discard("payment")
        ai.discard("payment")
    elif "payment" in rules:
        ai.discard("job_fee")
    elif "job_fee" in ai:
        ai.discard("payment")
    indicators = []
    for key, (weight, title, explanation) in SIGNALS.items():
        if key in rules | ai:
            source = (
                "Rule + AI"
                if key in rules & ai
                else "Rule"
                if key in rules
                else "Local AI"
            )
            points = weight if key in rules else min(25, weight)
            indicators.append(
                Indicator(
                    key=key,
                    title=title,
                    explanation=explanation,
                    points=points,
                    source=source,
                    cues=[
                        term
                        for term in CUES.get(key, ())
                        if re.search(rf"(?<!\w){re.escape(term.lower())}(?!\w)", text)
                    ][:3],
                )
            )
    indicators.sort(key=lambda item: -item.points)
    categories = {
        "job_fee": "Recruitment scam",
        "credentials": "Credential phishing",
        "remote_access": "Remote access scam",
        "reward": "Prize or investment lure",
        "identity": "Identity theft",
        "payment": "Payment scam",
        "impersonation": "Impersonation",
        "malicious_link": "Phishing",
        "injection": "Content manipulation",
    }
    category = next(
        (
            name
            for group in (rules, ai)
            for key, name in categories.items()
            if key in group
        ),
        None,
    )
    if not category:
        category = (
            "Suspicious URL"
            if state["url_flags"]
            else "Social engineering"
            if indicators
            else "No clear pattern"
        )
    return {
        "indicators": indicators,
        "category": category,
        "score": min(100, sum(i.points for i in indicators)),
    }
