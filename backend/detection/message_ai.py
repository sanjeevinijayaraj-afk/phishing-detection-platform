"""Extract links and scam-style wording from a pasted SMS, e-mail or chat message.

The message text is analysed in memory and never stored. Wording checks are a small, transparent English
phrase list (a heuristic, not proof): they only ever RAISE caution, they never clear a link.
"""
import re

TLDS = "com|net|org|in|io|co|xyz|top|info|biz|online|site|click|link|live|app|me|us|uk|ly|gl"
URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+"
    r"|(?:[a-z0-9-]+\.)+(?:" + TLDS + r")\b(?:/[^\s<>\"'()\[\]{}]*)?", re.IGNORECASE)
_LEFT_OK = re.compile(r"[A-Za-z0-9@_./-]")

FLAGS = {
    "urgency": ["urgent", "immediately", "within 24 hours", "act now", "last chance", "expires today", "final notice", "right away"],
    "credentials": ["password", "otp", "one time password", "cvv", "card number", "pin number", "verify your account",
                    "confirm your identity", "update your details", "kyc"],
    "threat": ["account will be suspended", "account has been suspended", "account is blocked", "account has been blocked",
               "legal action", "unusual activity", "unauthorized login", "security alert"],
    "reward": ["you have won", "you've won", "congratulations", "lottery", "gift card", "claim your", "claim now",
               "cashback", "refund"],
}
_FLAG_RE = {(cat, p): re.compile(r"(?<![a-z0-9])" + re.escape(p) + r"(?![a-z0-9])")
            for cat, phrases in FLAGS.items() for p in phrases}


def extract_urls(text, limit=10):
    """Return (links, truncated). Links are returned as written (minus trailing punctuation), de-duplicated."""
    seen, out = set(), []
    for m in URL_RE.finditer(text):
        if m.start() > 0 and not m.group(0).lower().startswith(("http", "www.")) and _LEFT_OK.match(text[m.start() - 1]):
            continue
        link = m.group(0).rstrip(".,;:!?")
        key = link.lower()
        if link and key not in seen:
            seen.add(key)
            out.append(link)
    return out[:limit], len(out) > limit


def text_flags(text):
    low = text.lower().replace("\u2019", "'")
    matches = [{"category": c, "phrase": p} for (c, p), rx in _FLAG_RE.items() if rx.search(low)]
    cats = [c for c in FLAGS if any(m["category"] == c for m in matches)]
    return {"categories": cats, "matches": matches}
