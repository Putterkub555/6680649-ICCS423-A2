# IOC Extractor

A command-line tool that scans a text file and pulls out indicators of compromise (IOCs): IP addresses, URLs, domains, email addresses, and MD5/SHA1/SHA256 hashes.

## Why I built this

When you're looking at a phishing email or a chunk of a log file, you usually end up manually picking out the IPs, URLs, and hashes so you can check them somewhere else (VirusTotal, a blocklist, etc). That's slow and you can easily miss something, especially if the IOCs are "defanged" (like `hxxps://evil[.]com` instead of a clickable link). This tool just automates that first step — point it at a file, get a list of everything it found, grouped by type.

## Who this is for

Mostly meant for security students / CTF players / anyone doing a quick first pass over a log or sample email. Not a replacement for a real SIEM or threat-intel platform, it's just a small helper script.

## What it does

- Finds IPv4 addresses, URLs, domains, emails, and MD5/SHA1/SHA256 hashes in a text file
- Automatically un-defangs things like `hxxp://`, `[.]`, `(.)`, `[at]` before scanning, so it still works on threat notes that intentionally break up IOCs
- Doesn't double-count a domain if it's already part of a URL or email it found
- De-dupes and sorts everything
- Can output as plain text, JSON, or CSV
- `--defang` flag re-defangs its own output, so you can paste the results somewhere without them becoming clickable links
- Gives a clear error message for bad input (missing file, folder instead of a file, etc) instead of crashing

## What it does NOT do

- No network calls at all — everything is done locally on the file you give it, no VirusTotal/WHOIS/DNS lookups
- Doesn't tell you if something is actually malicious, it just extracts and lists candidate IOCs for you to check yourself
- Doesn't scan live hosts or networks

## Installation

You need Python 3.8+, nothing else (standard library only).

```bash
git clone <your-repo-url>
cd 6680649-ICCS423-A2
python3 --version
```

That's it, there's no pip install step (see `requirements.txt`).

## Quick start

```bash
python3 src/tool.py examples/input-sample-1.txt
```

## Example

Input (`examples/input-sample-1.txt`, a made-up server log):

```
Jul 10 03:14:22 webserver sshd[1122]: Failed password for invalid user admin from 203.0.113.45 port 51422 ssh2
Jul 10 03:15:03 webserver nginx: 200 GET http://update-service-check.example.net/payload.php
Jul 10 03:16:10 webserver clamav: detected file with hash 44d88612fea8a8f36de82e1278abb02f (EICAR-Test-File)
Jul 10 03:16:45 webserver mail: alert sent to soc-analyst@example.com regarding suspicious login
```

Running:

```bash
python3 src/tool.py examples/input-sample-1.txt
```

gives:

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

There are two more examples in `examples/` (a defanged phishing email, and a clean file with no IOCs at all) with their expected JSON output next to them.

## Options

- `input_file` — the file to scan (required)
- `-f, --format {text,json,csv}` — output format, default is `text`
- `-o, --output FILE` — write to a file instead of printing to the terminal
- `--types ip,url,domain,email,hash` — only show certain IOC types, default is all of them
- `--defang` — defang the IOCs in the output so they're safe to paste elsewhere
- `--no-refang-input` — turn off the automatic un-defanging of the input file

Run `python3 src/tool.py --help` to see all of this from the tool itself.

## Known limitations

- Bare domain detection uses a hardcoded list of common TLDs (see `src/ioc_extractor/patterns.py`) — a domain with a TLD not in that list won't get picked up as a standalone domain (URLs and emails still work fine though)
- Only handles IPv4, not IPv6
- Doesn't flag private IP ranges (10.x, 192.168.x, etc) differently from public ones, it just checks the syntax is valid
- It's regex-based, not a real parser, so IOCs split weirdly across line breaks might get missed

## Safety note

This tool only reads a local file you give it — no network activity at all. Only run it on your own logs / sample data / files you're actually allowed to look at. Don't use anything it finds to go poke at systems you don't have permission to touch.

## License

MIT, see [LICENSE](LICENSE).
