"""Core extraction logic: turn raw text into a structured set of IOCs."""

from dataclasses import dataclass, field
from typing import List

from . import patterns


@dataclass
class ExtractionResult:
    ips: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    emails: List[str] = field(default_factory=list)
    md5: List[str] = field(default_factory=list)
    sha1: List[str] = field(default_factory=list)
    sha256: List[str] = field(default_factory=list)

    def total(self) -> int:
        return (
            len(self.ips) + len(self.urls) + len(self.domains)
            + len(self.emails) + len(self.md5) + len(self.sha1)
            + len(self.sha256)
        )


def refang(text: str) -> str:
    """Convert analyst-defanged IOCs (hxxp://, [.] , [at]) back to normal form."""
    for pattern, replacement in patterns.REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


def _spans_overlap(a, b) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def _is_valid_ipv4(candidate: str) -> bool:
    octets = candidate.split(".")
    return len(octets) == 4 and all(0 <= int(octet) <= 255 for octet in octets)


def extract(text: str, refang_input: bool = True) -> ExtractionResult:
    """Extract IPs, URLs, domains, emails, and hashes from a block of text."""
    working_text = refang(text) if refang_input else text

    email_matches = list(patterns.EMAIL_PATTERN.finditer(working_text))
    url_matches = list(patterns.URL_PATTERN.finditer(working_text))

    emails = sorted({m.group(0) for m in email_matches})
    # Strip trailing sentence punctuation a URL regex commonly over-captures,
    # e.g. "visit http://evil.com/x.exe." should not keep the final period.
    urls = sorted({m.group(0).rstrip(".,;:!?\"'") for m in url_matches})

    # Bare domains that are really just part of an already-found email or
    # URL (e.g. the "example.com" inside "http://example.com/x") shouldn't
    # also be reported as a standalone domain IOC.
    claimed_spans = [m.span() for m in email_matches] + [m.span() for m in url_matches]
    domains = set()
    for match in patterns.DOMAIN_PATTERN.finditer(working_text):
        if any(_spans_overlap(match.span(), span) for span in claimed_spans):
            continue
        domains.add(match.group(0).lower())

    ips = sorted({
        m.group(0) for m in patterns.IPV4_PATTERN.finditer(working_text)
        if _is_valid_ipv4(m.group(0))
    })

    sha256 = {m.group(0).lower() for m in patterns.SHA256_PATTERN.finditer(working_text)}
    sha1 = {m.group(0).lower() for m in patterns.SHA1_PATTERN.finditer(working_text)}
    md5 = {m.group(0).lower() for m in patterns.MD5_PATTERN.finditer(working_text)}

    return ExtractionResult(
        ips=ips,
        urls=urls,
        domains=sorted(domains),
        emails=emails,
        md5=sorted(md5),
        sha1=sorted(sha1),
        sha256=sorted(sha256),
    )
