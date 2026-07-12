# IOC Extractor

A command-line tool that scans a text file (log, email, incident note, threat report) and pulls out indicators of compromise: IP addresses, URLs, domains, email addresses, and MD5/SHA1/SHA256 hashes.

## The Problem It Solves

When triaging a phishing email, an SSH log, or a pasted threat report, an analyst usually needs to manually pick out IPs, URLs, domains, emails, and hashes before they can be checked against a blocklist or threat-intel feed. This is slow and error-prone, especially when the source text uses "defanged" IOCs (e.g. `hxxps://evil[.]com`) to keep them from being clickable. IOC Extractor automates that first triage step: point it at a file and get a clean, categorized, de-duplicated list of every IOC it found, in text, JSON, or CSV.

## Who Should Use This

- Security students and CTF players who want a fast way to pull IOCs out of a log or sample file during a lab exercise.
- SOC analysts or incident responders doing a first pass over a suspicious email or log excerpt.
- Developers who want a small, readable example of a regex-based text-analysis security tool.

## What It Does

- Extracts IPv4 addresses, URLs, bare domains, email addresses, and MD5/SHA1/SHA256 hashes from a text file.
- Automatically "refangs" common defanged IOC formats (`hxxp://`, `[.]`, `(.)`, `[at]`) before matching, so analyst-shared threat notes work out of the box.
- Avoids double-counting: a domain that is part of a matched URL or email is not also reported as a standalone domain.
- De-duplicates and sorts results.
- Outputs as human-readable text, JSON, or CSV.
- Can defang its own output (`--defang`) so extracted URLs/IPs/domains are safe to paste into a chat or ticket without becoming clickable.
- Validates input (missing file, directory instead of file, unreadable file, invalid options) with clear error messages.

## What It Does NOT Do

- It does not query any threat-intelligence API, VirusTotal, WHOIS, or DNS — everything is offline, local text analysis only.
- It does not scan live networks, hosts, or third-party systems.
- It does not attempt to determine whether a found IOC is actually malicious — it only extracts and categorizes candidates for further human review.
- It is not a replacement for a SIEM; it's a lightweight first-pass triage tool for individual files.

## Installation

Requires Python 3.8+ and no external packages (standard library only).

```bash
git clone <your-repo-url>
cd 6680649-ICCS423-A2
python3 --version   # confirm 3.8 or newer
```

There is nothing to `pip install` — see [requirements.txt](requirements.txt).

## Quick Start

```bash
python3 src/tool.py examples/input-sample-1.txt
```

## Example Input and Output

Input (`examples/input-sample-1.txt`, a trimmed server log):

```
Jul 10 03:14:22 webserver sshd[1122]: Failed password for invalid user admin from 203.0.113.45 port 51422 ssh2
Jul 10 03:15:03 webserver nginx: 200 GET http://update-service-check.example.net/payload.php
Jul 10 03:16:10 webserver clamav: detected file with hash 44d88612fea8a8f36de82e1278abb02f (EICAR-Test-File)
Jul 10 03:16:45 webserver mail: alert sent to soc-analyst@example.com regarding suspicious login
```

Command:

```bash
python3 src/tool.py examples/input-sample-1.txt
```

Output:

```
IOC Extraction Report
======================
File: examples/input-sample-1.txt
Total IOCs found: 5

[IPv4 Addresses] (2)
  - 198.51.100.23
  - 203.0.113.45

[URLs] (1)
  - http://update-service-check.example.net/payload.php

[Email Addresses] (1)
  - soc-analyst@example.com

[MD5 Hashes] (1)
  - 44d88612fea8a8f36de82e1278abb02f
```

See `examples/` for two more worked cases (a defanged phishing email, and a clean file with no IOCs) with their matching expected JSON output.

## Main Options

| Option | Description |
|---|---|
| `input_file` | Path to the text file to scan (required, positional) |
| `-f`, `--format {text,json,csv}` | Output format (default: `text`) |
| `-o`, `--output FILE` | Write output to a file instead of stdout |
| `--types TYPES` | Comma-separated subset of `ip,url,domain,email,hash` to report (default: all) |
| `--defang` | Defang the IOCs in the output (e.g. `hxxp://`, `evil[.]com`) so they're safe to share |
| `--no-refang-input` | Skip converting defanged IOCs in the input back to standard form before matching |

Run `python3 src/tool.py --help` for the full list.

## Known Limitations

- Domain detection uses a curated list of common TLDs (see `src/ioc_extractor/patterns.py`); an IOC with an obscure or new TLD not in that list will not be recognized as a bare domain (URLs and emails are unaffected).
- IPv6 addresses are not extracted, only IPv4.
- The tool does not distinguish private/reserved IP ranges (e.g. `10.0.0.0/8`) from public ones — all valid IPv4 syntax is reported.
- Extraction is regex-based, not a full parser; unusual formatting (e.g. IOCs split across line breaks) may be missed.

## Safety and Ethical Use

This tool only reads local files you provide — it makes no network connections and takes no offensive action. Only run it against your own logs, sample data, or files you are authorized to analyze. Do not use it, or any IOCs it extracts, to attack, scan, or interact with systems you do not own or have written authorization to test.

## License

Released under the MIT License — see [LICENSE](LICENSE).
