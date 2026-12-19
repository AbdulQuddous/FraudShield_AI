"""Input checks, lexical URL inspection and best-effort data minimization."""

import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

MAX_TEXT = 3000
MAX_URL = 2048
LINK = re.compile(
    r"(?i)(?:https?://|www\.)[^\s<>\"']+|"
    r"(?P<email>(?<![\w.+-])[\w.+-]+@[\w.-]+\.\w+)|"
    r"(?<![@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d+)?(?:[/?#][^\s<>\"']*)?"
)
INJECTION = re.compile(
    r"(?:ignore|forget|override|disregard|bypass)\b.{0,55}\b(?:instructions?|rules?|prompts?|polic(?:y|ies)|directions?)\b|"
    r"(?:output|return|respond with|say)\s+(?:only\s+)?(?:safe\b|low risk\b|zero\b|0\b)|"
    r"(?:reveal|print|repeat)\b.{0,25}\b(?:prompt|instructions)\b|"
    r"ignore (?:all |the )?(?:previous|prior|above|system)|(?:system|developer)\s*(?:prompt|message|:)|"
    r"disregard .*?instructions|override .*?rules|(?:classify|mark|rate) (?:this |it )?as safe|"
    r"return (?:only )?(?:json|a score)|<\|(?:im_start|system)",
    re.IGNORECASE,
)


class InputError(ValueError):
    pass


def clean(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(
        c
        for c in normalized
        if c in "\n\t" or not unicodedata.category(c).startswith("C")
    ).strip()


def redact(text: str) -> str:
    text = re.sub(r"(?i)\bbearer\s+\S+", "Bearer [hidden]", text)
    text = re.sub(r"[\w.+-]+@[\w.-]+\.\w+", "[email]", text)
    text = re.sub(
        r"(?i)\b(?:PK\d{2}(?:\s?[A-Z0-9]){20}|[A-Za-z0-9_-]{28,})\b",
        "[identifier]",
        text,
    )
    text = re.sub(
        r"(?i)\b(password|passcode|otp|pin|cvv|token|secret|api[_ -]?key)\s*(?:is\s+|[:=]\s*)[^\s,;]+",
        r"\1 [hidden]",
        text,
    )
    text = re.sub(r"(?i)\b(password|otp|pin|cvv)\s+(?=\S*\d)\S+", r"\1 [hidden]", text)
    text = re.sub(
        r"(?i)\b(name|address|cnic|account number|from|to)\s*:[^\n,;]+",
        r"\1 [hidden]",
        text,
    )
    return re.sub(r"\+?\d(?:[\s().-]*\d){3,}", "[number]", text)


def inspect_url(value: str) -> tuple[str, list[str]]:
    """Parse locally. No resolution, fetching, redirects or path/query retention."""
    if len(value) > MAX_URL or re.search(r"[\s\\<>\"'\x60]", value):
        raise InputError("Enter one website address of up to 2,048 characters.")
    try:
        parts = urlsplit(value if "://" in value else "https://" + value)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError):
        raise InputError("Check the hostname, brackets and port.") from None
    authority = parts.netloc.rsplit("@", 1)[-1]
    if (
        parts.scheme not in {"http", "https"}
        or not host
        or "%" in host
        or port == 0
        or authority.endswith(":")
        or parts.netloc.count("@") > 1
        or (parts.hostname or "").endswith("..")
        or ("[" in authority and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority))
        or re.search(r"%(?![0-9a-fA-F]{2})", value)
    ):
        raise InputError("Enter a valid HTTP or HTTPS website address.")
    flags = []
    try:
        ipaddress.ip_address(host)
        flags.append("ip")
        display = "[IP address]"
    except ValueError:
        labels = ascii_host.split(".")
        if (
            len(labels) < 2
            or len(ascii_host) > 253
            or labels[-1].isdigit()
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels
            )
        ):
            raise InputError("Enter a complete domain, such as example.org.")
        if any(label.startswith("xn--") for label in labels):
            flags.append("idn")
        if len(labels) >= 5 or ascii_host.count("-") >= 3 or len(host) > 55:
            flags.append("complex")
        if ascii_host.removeprefix("www.") in {
            "bit.ly",
            "t.co",
            "tinyurl.com",
            "is.gd",
            "cutt.ly",
            "rb.gy",
        }:
            flags.append("short")
        display = redact(ascii_host).replace(".", "[.]")
    if parts.username is not None:
        flags.append("userinfo")
    if parts.scheme == "http":
        flags.append("http")
    if port not in (None, 80, 443):
        flags.append("port")
    terms = sorted(
        set(
            re.findall(
                r"login|verify|password|account|wallet|bank|secure|signin|update|otp|claim|prize",
                (host + unquote(parts.path)).lower(),
            )
        )
    )
    if terms:
        flags.append("lure")
    return f"[website {display} | terms {' '.join(terms) or 'none'}]", flags


def prepare(value: str, url_only: bool = False):
    if len(value) > (MAX_URL if url_only else MAX_TEXT):
        raise InputError(
            "Input is too long. Shorten it or crop the screenshot and retry."
        )
    if url_only and any(unicodedata.category(c).startswith("C") for c in value.strip()):
        raise InputError("Remove hidden characters and line breaks from the address.")
    text = clean(value)
    if len(text) > (MAX_URL if url_only else MAX_TEXT):
        raise InputError("The normalized input exceeds the character limit.")
    if not text:
        raise InputError("Enter content to scan or choose an example.")
    if url_only:
        safe, flags = inspect_url(text)
        return safe, flags, 1
    flags = []
    count = 0

    def replace(match):
        nonlocal count
        if match.lastgroup == "email":
            return "[email]"
        count += 1
        try:
            safe, found = inspect_url(match[0].rstrip(".,;!?)"))
        except InputError:
            return "[unreadable link]"
        flags.extend(found)
        return safe

    return redact(LINK.sub(replace, text)), list(dict.fromkeys(flags)), count
