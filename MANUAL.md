# IOC Extractor — User Manual

This manual explains, in detail, how to install, run, and interpret the output of the IOC Extractor tool. For a quick overview, see [README.md](README.md).

## 1. Requirements and Supported Environment

- Python 3.8 or newer (tested on 3.9).
- No external Python packages — the tool only uses the standard library (`re`, `argparse`, `json`, `csv`, `pathlib`, `datetime`).
- Works on macOS, Linux, and Windows (anywhere Python 3 runs).
- No network access is required or used.

## 2. Installation

```bash
git clone <your-repo-url>
cd 6680649-ICCS423-A2
```

That's it — there is no build step and no dependencies to install. Confirm your Python version:

```bash
python3 --version
```

If this prints `Python 3.8` or higher, you are ready to go.

## 3. Step-by-Step Usage Guide

### 3.1 Run the tool against a file

```bash
python3 src/tool.py <path-to-file>
```

Example:

```bash
python3 src/tool.py examples/input-sample-1.txt
```

By default this prints a human-readable text report to the terminal.

### 3.2 Choose an output format

```bash
python3 src/tool.py examples/input-sample-1.txt --format json
python3 src/tool.py examples/input-sample-1.txt --format csv
```

### 3.3 Save output to a file instead of the terminal

```bash
python3 src/tool.py examples/input-sample-1.txt --format json --output report.json
```

### 3.4 Filter to specific IOC types

```bash
python3 src/tool.py examples/input-sample-1.txt --types ip,url
```

Valid types: `ip`, `url`, `domain`, `email`, `hash`.

### 3.5 Defang the output for safe sharing

```bash
python3 src/tool.py examples/input-sample-2.txt --defang
```

This converts extracted URLs/IPs/domains/emails into a "defanged" form (`hxxps://`, `evil[.]com`) so they cannot be accidentally clicked or resolved if you paste the report into a chat, ticket, or document.

### 3.6 Skip auto-refanging of the input

By default, the tool converts common defanged formats it finds in the *input* (e.g. `hxxp://`, `[.]`) back into normal form before scanning, so it can still recognize them as IOCs. If you want to disable this and only match already-fanged (normal) IOCs:

```bash
python3 src/tool.py examples/input-sample-2.txt --no-refang-input
```

## 4. Command, Option, and Mode Reference

| Argument | Required | Description |
|---|---|---|
| `input_file` | Yes | Positional path to the text file to scan. |
| `-f`, `--format {text,json,csv}` | No | Output format. `text` (default) is for reading in a terminal; `json` is for piping into other tools; `csv` is for spreadsheets. |
| `-o`, `--output FILE` | No | Write the report to `FILE` instead of printing to stdout. |
| `--types TYPES` | No | Comma-separated list restricting which IOC categories are reported: `ip`, `url`, `domain`, `email`, `hash`. Default: all five. |
| `--defang` | No | Flag. Defangs IOCs in the output. |
| `--no-refang-input` | No | Flag. Disables automatic refanging of defanged IOCs found in the input file. |
| `-h`, `--help` | No | Shows built-in help text and exits. |

## 5. Input File Format

The tool accepts **any plain text file** — there is no required structure. It has been tested against:

- Server / SSH / web logs (one event per line).
- Saved email bodies or headers (including defanged IOCs).
- Freeform incident notes or threat-report excerpts.

The file is read as UTF-8; bytes that cannot be decoded are replaced rather than causing a crash. IOCs may appear anywhere in the text, in any order, and defanged or in normal form (as long as `--no-refang-input` is not used for defanged forms).

Recognized defanging conventions in the input:

| Defanged form | Refanged to |
|---|---|
| `hxxp://`, `hxxps://` | `http://`, `https://` |
| `[.]`, `(.)` | `.` |
| `[at]`, `(at)`, `[@]` | `@` |
| `[://]`, `(://)` | `://` |

## 6. Output Field Reference

### Text format

A header block (file name, total count) followed by one section per non-empty category, each showing a count and a bulleted list of values. `No IOCs found.` is printed if the file contains none.

### JSON format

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

| Field | Meaning |
|---|---|
| `source_file` | The file that was scanned. |
| `generated_at` | UTC timestamp when the report was generated. |
| `total_iocs` | Sum of all IOCs across every included category. |
| `iocs.ips` | De-duplicated, sorted list of valid IPv4 addresses found. |
| `iocs.urls` | De-duplicated, sorted list of full URLs found (`http`, `https`, or `ftp`). |
| `iocs.domains` | Bare domains found that are **not** already part of a matched URL or email. |
| `iocs.emails` | De-duplicated, sorted list of email addresses found. |
| `iocs.md5` / `iocs.sha1` / `iocs.sha256` | Hex strings matching each hash length (32 / 40 / 64 hex characters). |

If `--types` was used, only the requested categories appear in the `iocs` object.

### CSV format

Two columns: `type` (one of `ips`, `urls`, `domains`, `emails`, `md5`, `sha1`, `sha256`) and `value`. One row per IOC.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `Error: File not found: <path>` | The path given doesn't exist. | Check the path and current working directory; use an absolute path if unsure. |
| `Error: Expected a file but got a directory: <path>` | You passed a directory instead of a file. | Point the tool at a specific file inside that directory. |
| `Error: Permission denied reading file: <path>` | The file exists but you lack read permission. | Fix file permissions or run with a user that has access. |
| `Error: Invalid IOC type(s): ...` | A value passed to `--types` isn't one of `ip,url,domain,email,hash`. | Re-check spelling; the error message lists the valid options. |
| `No IOCs found.` (text) / `"total_iocs": 0` (JSON) | The file legitimately contains no recognizable IOCs. | This is not an error — verify with `examples/input-sample-3-clean.txt` to see the same behavior on a known-clean file. |
| A URL/domain you expected is missing | Its TLD isn't in the curated list in `src/ioc_extractor/patterns.py`, or the IOC is split across multiple lines. | Add the TLD to `COMMON_TLDS` in `patterns.py` if you need broader coverage. |

## 8. Complete Worked Example

Input file `examples/input-sample-2.txt` (a sample defanged phishing email):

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

Walkthrough: the tool first refanged the input (converting `hxxps://`, `[.]`, and `[at]` back to standard form) so its regexes could recognize the IOCs, extracted one IP, one URL, three emails, and one SHA256 hash, then — because `--defang` was passed — re-defanged the string-type IOCs (IPs, URLs, domains, emails) in the final output so the report itself is safe to paste elsewhere. Hashes are never defanged since they contain no dots or protocol markers to mask.
