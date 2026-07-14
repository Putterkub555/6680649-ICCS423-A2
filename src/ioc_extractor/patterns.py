# all the regexes for finding IOCs in text, plus the defang/refang rules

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

# list of common TLDs, so we don't match every "word.word" as a domain
# (not a complete list, just the common ones)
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

# rules to undo "defanging" (hxxp://evil[.]com -> http://evil.com) so the
# regexes above can actually match it
REFANG_RULES = [
    (re.compile(r"hxxps", re.IGNORECASE), "https"),
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)"), "."),
    (re.compile(r"\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[@\]"), "@"),
    (re.compile(r"\[://\]|\(://\)"), "://"),
]
