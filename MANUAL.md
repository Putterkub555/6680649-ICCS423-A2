# User Manual — IOC Extractor

More detailed usage notes than the README. See [README.md](README.md) for the quick overview.

## Requirements

- Python 3.8+ (I tested on 3.9.6)
- No pip packages needed, just the standard library (`re`, `argparse`, `json`, `csv`, `pathlib`, `datetime`)
- Should work on macOS, Linux, or Windows since it's plain Python
- No internet connection needed/used

## Installing

```bash
git clone <your-repo-url>
cd 6680649-ICCS423-A2
python3 --version
```

Nothing else to install. If `python3 --version` shows 3.8 or higher you're good.

## Basic usage

Run it against a file:

```bash
python3 src/tool.py <path-to-file>
```

e.g.

```bash
python3 src/tool.py examples/input-sample-1.txt
```

By default it prints a text report to the terminal.

### Changing the output format

```bash
python3 src/tool.py examples/input-sample-1.txt --format json
python3 src/tool.py examples/input-sample-1.txt --format csv
```

### Saving to a file

```bash
python3 src/tool.py examples/input-sample-1.txt --format json --output report.json
```

### Only showing certain IOC types

```bash
python3 src/tool.py examples/input-sample-1.txt --types ip,url
```

Valid types: `ip`, `url`, `domain`, `email`, `hash`.

### Defanging the output

```bash
python3 src/tool.py examples/input-sample-2.txt --defang
```

Turns URLs/IPs/domains/emails in the output into a defanged form (`hxxps://`, `evil[.]com`) so it's safe to paste into a chat or a ticket without it turning into a clickable link.

### Turning off input un-defanging

By default the tool converts defanged text it finds in the input (`hxxp://`, `[.]`, etc.) back to normal before scanning, so it can still find those IOCs. If you don't want that:

```bash
python3 src/tool.py examples/input-sample-2.txt --no-refang-input
```

## Command / option reference

- `input_file` (required) — path to the file to scan
- `-f, --format {text,json,csv}` — output format, `text` by default
- `-o, --output FILE` — write report to a file instead of stdout
- `--types TYPES` — comma separated subset of `ip,url,domain,email,hash`, default is all
- `--defang` — defang the IOCs in the output
- `--no-refang-input` — don't un-defang the input before scanning
- `-h, --help` — built-in help

## Input file format

Any plain text file works, there's no required structure. I tested it against:
- server / SSH / web logs
- saved email bodies/headers, including defanged ones
- freeform notes

The file gets read as UTF-8 and bad bytes get replaced instead of crashing the tool. IOCs can be anywhere in the text, defanged or not (unless you pass `--no-refang-input`).

Defanging formats it recognizes:

- `hxxp://`, `hxxps://` → `http://`, `https://`
- `[.]`, `(.)` → `.`
- `[at]`, `(at)`, `[@]` → `@`
- `[://]`, `(://)` → `://`

## Output fields

### text format

Just a header (file name + total count) then one section per category that actually has matches, with a count and a bullet list. If nothing was found it just prints `No IOCs found.`

### json format

```json
{
  "source_file": "examples/input-sample-1.txt",
  "generated_at": "2026-07-12T08:45:39.283093+00:00",
  "total_iocs": 5,
  "iocs": {
    "ips": ["198.51.100.23", "203.0.113.45"],
    "urls": ["http://update-service-check.example.net/payload.php"],
    "domains": [],
    "emails": ["soc-analyst@example.com"],
    "md5": ["44d88612fea8a8f36de82e1278abb02f"],
    "sha1": [],
    "sha256": []
  }
}
```

- `source_file` — the file that got scanned
- `generated_at` — UTC timestamp of when the report was made
- `total_iocs` — total count across all included categories
- `iocs.ips` / `urls` / `domains` / `emails` — sorted, de-duped lists
- `iocs.md5` / `sha1` / `sha256` — hex strings matching each hash length (32/40/64 chars)

If you used `--types`, only the categories you asked for show up in `iocs`.

### csv format

Two columns, `type` and `value`, one IOC per row.

## Troubleshooting

- `Error: File not found: <path>` — the path doesn't exist, double check it (try an absolute path if you're not sure where your terminal is)
- `Error: Expected a file but got a directory: <path>` — you pointed it at a folder, give it a specific file instead
- `Error: Permission denied reading file: <path>` — file exists but you can't read it, check permissions
- `Error: Invalid IOC type(s): ...` — something in `--types` wasn't one of `ip,url,domain,email,hash`, check spelling
- `No IOCs found.` — not an error, the file just doesn't have anything recognizable in it (see `examples/input-sample-3-clean.txt` for what that looks like)
- Missing a URL/domain you expected — probably its TLD isn't in the list in `patterns.py`, or the IOC got split across two lines

## Worked example

Input `examples/input-sample-2.txt` (a made-up defanged phishing email):

```
From: "IT Support" <support@secure-billing-update.info>
To: employee@example.com
Subject: Urgent - Verify your account

Verification link: hxxps://secure-billing-update[.]info/login/verify

If you believe this is an error, contact billing-support[at]secure-billing-update[.]info

Reference server: 198[.]51[.]100[.]77
Attachment SHA256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

Command:

```bash
python3 src/tool.py examples/input-sample-2.txt --defang --format json
```

Output:

```json
{
  "source_file": "examples/input-sample-2.txt",
  "generated_at": "...",
  "total_iocs": 6,
  "iocs": {
    "ips": ["198[.]51[.]100[.]77"],
    "urls": ["hxxps://secure-billing-update[.]info/login/verify"],
    "domains": [],
    "emails": [
      "billing-support@secure-billing-update[.]info",
      "employee@example[.]com",
      "support@secure-billing-update[.]info"
    ],
    "md5": [],
    "sha1": [],
    "sha256": ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]
  }
}
```

What happened: the tool first un-defanged the input (converted `hxxps://`, `[.]`, `[at]` back to normal) so the regexes could recognize the IOCs, found 1 IP, 1 URL, 3 emails and 1 SHA256 hash, then since `--defang` was passed, it defanged those values again for the final output. Hashes never get defanged since there's no `.` or `://` in them to hide.
