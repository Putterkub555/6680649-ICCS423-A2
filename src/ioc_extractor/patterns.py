"""Regular expressions used to recognize each IOC type, plus defanging rules."""

import re

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

URL_PATTERN = re.compile(
    r"\b(?:https?|ftp)://[^\s<>\"'\)\]]+",
    re.IGNORECASE,
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# A curated (non-exhaustive) list of common TLDs so bare-domain matching
# doesn't fire on every "word.word" pair (e.g. "e.g" or "Mr.Smith").
COMMON_TLDS = [
    "com", "net", "org", "io", "gov", "edu", "info", "biz", "co", "uk",
    "us", "ru", "cn", "de", "fr", "jp", "in", "br", "au", "ca", "ch",
    "nl", "se", "no", "fi", "dk", "pl", "it", "es", "pt", "gr", "tr",
    "kr", "tw", "hk", "sg", "my", "th", "vn", "ph", "id", "xyz",
    "online", "site", "top", "club", "shop", "tech", "dev", "app",
    "me", "tv", "cc", "ws", "name", "mobi", "asia", "pro", "int", "mil",
]

DOMAIN_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:" + "|".join(COMMON_TLDS) + r")\b",
    re.IGNORECASE,
)

MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_PATTERN = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")

# (pattern, replacement) pairs applied in order to "refang" analyst-defanged
# text (e.g. "hxxp://evil[.]com") back into its normal, matchable form.
REFANG_RULES = [
    (re.compile(r"hxxps", re.IGNORECASE), "https"),
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)"), "."),
    (re.compile(r"\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[@\]"), "@"),
    (re.compile(r"\[://\]|\(://\)"), "://"),
]
