"""Test suite for the IOC extractor.

Run with:  python3 -m unittest discover -s tests -v
(executed from the project root; tests/__init__ adjusts sys.path so the
`ioc_extractor` package under src/ can be imported without installation)
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from ioc_extractor import extractor, formatter, cli  # noqa: E402


class ExtractionTests(unittest.TestCase):
    """Direct tests against the extraction engine (normal + edge cases)."""

    def test_normal_log_extracts_all_ioc_types(self):
        text = (
            "Failed login from 203.0.113.45. "
            "Payload fetched from http://bad-example.net/x.exe. "
            "Report to soc@example.com. "
            "Hash: 44d88612fea8a8f36de82e1278abb02f"
        )
        result = extractor.extract(text)
        self.assertEqual(result.ips, ["203.0.113.45"])
        self.assertEqual(result.urls, ["http://bad-example.net/x.exe"])
        self.assertEqual(result.emails, ["soc@example.com"])
        self.assertEqual(result.md5, ["44d88612fea8a8f36de82e1278abb02f"])

    def test_defanged_input_is_refanged_before_extraction(self):
        text = "Visit hxxps://evil[.]com or email admin[at]evil[.]com. Host: 198[.]51[.]100[.]7"
        result = extractor.extract(text)
        self.assertEqual(result.urls, ["https://evil.com"])
        self.assertEqual(result.emails, ["admin@evil.com"])
        self.assertEqual(result.ips, ["198.51.100.7"])

    def test_no_refang_input_flag_leaves_defanged_text_unmatched(self):
        text = "Visit hxxps://evil[.]com"
        result = extractor.extract(text, refang_input=False)
        self.assertEqual(result.urls, [])

    def test_domain_inside_url_is_not_double_counted(self):
        text = "http://example.com/path and also http://example.com/path"
        result = extractor.extract(text)
        self.assertEqual(result.urls, ["http://example.com/path"])
        self.assertNotIn("example.com", result.domains)

    def test_domain_inside_email_is_not_double_counted(self):
        text = "contact user@example.com for details"
        result = extractor.extract(text)
        self.assertEqual(result.emails, ["user@example.com"])
        self.assertNotIn("example.com", result.domains)

    def test_duplicate_iocs_are_deduplicated(self):
        text = "203.0.113.45 seen again at 203.0.113.45 and again 203.0.113.45"
        result = extractor.extract(text)
        self.assertEqual(result.ips, ["203.0.113.45"])

    def test_invalid_ipv4_octet_is_rejected(self):
        text = "This is not an IP: 999.999.999.999 but this is: 10.0.0.1"
        result = extractor.extract(text)
        self.assertEqual(result.ips, ["10.0.0.1"])

    def test_clean_text_yields_no_iocs(self):
        text = "The quarterly backup completed with no errors."
        result = extractor.extract(text)
        self.assertEqual(result.total(), 0)

    def test_hash_lengths_are_classified_correctly(self):
        md5 = "44d88612fea8a8f36de82e1278abb02f"
        sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        result = extractor.extract(f"{md5} {sha1} {sha256}")
        self.assertEqual(result.md5, [md5])
        self.assertEqual(result.sha1, [sha1])
        self.assertEqual(result.sha256, [sha256])


class FormatterTests(unittest.TestCase):
    def test_json_output_is_valid_and_filterable_by_type(self):
        result = extractor.extract("203.0.113.45 and user@example.com")
        rendered = formatter.render(
            result, fmt="json", source_file="in.txt", types={"ip"}, defang_output=False
        )
        payload = json.loads(rendered)
        self.assertEqual(payload["iocs"]["ips"], ["203.0.113.45"])
        self.assertNotIn("emails", payload["iocs"])

    def test_defang_output_masks_urls_and_ips(self):
        result = extractor.extract("http://evil.com and 10.0.0.1")
        rendered = formatter.render(
            result, fmt="text", source_file="in.txt",
            types={"ip", "url", "domain", "email", "hash"}, defang_output=True,
        )
        self.assertIn("hxxp://evil[.]com", rendered)
        self.assertIn("10[.]0[.]0[.]1", rendered)


class CliTests(unittest.TestCase):
    """End-to-end CLI tests via subprocess, matching how a real user runs the tool."""

    TOOL = str(SRC / "tool.py")

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, self.TOOL, *args], capture_output=True, text=True
        )

    def test_missing_file_gives_clear_error_and_exit_code_1(self):
        proc = self.run_tool("does-not-exist.txt")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("File not found", proc.stderr)

    def test_directory_as_input_gives_clear_error(self):
        proc = self.run_tool(str(ROOT / "examples"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("directory", proc.stderr)

    def test_invalid_types_flag_gives_clear_error(self):
        example = ROOT / "examples" / "input-sample-1.txt"
        proc = self.run_tool(str(example), "--types", "bogus")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Invalid IOC type", proc.stderr)

    def test_real_sample_file_runs_successfully(self):
        example = ROOT / "examples" / "input-sample-1.txt"
        proc = self.run_tool(str(example), "-f", "json")
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)
        self.assertIn("203.0.113.45", payload["iocs"]["ips"])

    def test_clean_file_reports_zero_iocs(self):
        example = ROOT / "examples" / "input-sample-3-clean.txt"
        proc = self.run_tool(str(example))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No IOCs found", proc.stdout)


if __name__ == "__main__":
    unittest.main()
