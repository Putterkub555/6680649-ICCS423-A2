# command line entry point - parses args and calls extractor/formatter

import argparse
import sys
from pathlib import Path

from . import extractor, formatter

VALID_TYPES = {"ip", "url", "domain", "email", "hash"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ioc-extractor",
        description=(
            "Extract indicators of compromise (IPs, URLs, domains, emails, "
            "and file hashes) from a text file, such as a log or a saved email."
        ),
    )
    parser.add_argument("input_file", help="Path to the text file to scan")
    parser.add_argument(
        "-f", "--format", choices=["text", "json", "csv"], default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "-o", "--output", help="Write output to this file instead of stdout",
    )
    parser.add_argument(
        "--types",
        help=(
            "Comma-separated list of IOC types to include: "
            "ip,url,domain,email,hash (default: all)"
        ),
    )
    parser.add_argument(
        "--defang", action="store_true",
        help="Defang output IOCs for safe sharing (e.g. hxxp://, evil[.]com)",
    )
    parser.add_argument(
        "--no-refang-input", action="store_true",
        help="Do not convert defanged IOCs found in the input back to standard form",
    )
    return parser


def parse_types(types_arg):
    if not types_arg:
        return set(VALID_TYPES)
    requested = {t.strip().lower() for t in types_arg.split(",") if t.strip()}
    invalid = requested - VALID_TYPES
    if invalid:
        raise ValueError(
            f"Invalid IOC type(s): {', '.join(sorted(invalid))}. "
            f"Valid types are: {', '.join(sorted(VALID_TYPES))}"
        )
    return requested


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    input_path = Path(args.input_file)

    if not input_path.exists():
        print(f"Error: File not found: {input_path}", file=sys.stderr)
        return 1
    if input_path.is_dir():
        print(f"Error: Expected a file but got a directory: {input_path}", file=sys.stderr)
        return 1

    try:
        types = parse_types(args.types)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    try:
        text = input_path.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        print(f"Error: Permission denied reading file: {input_path}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: Could not read file {input_path}: {exc}", file=sys.stderr)
        return 1

    result = extractor.extract(text, refang_input=not args.no_refang_input)
    output_text = formatter.render(
        result,
        fmt=args.format,
        source_file=str(input_path),
        types=types,
        defang_output=args.defang,
    )

    if args.output:
        try:
            Path(args.output).write_text(output_text, encoding="utf-8")
        except OSError as exc:
            print(f"Error: Could not write output file {args.output}: {exc}", file=sys.stderr)
            return 1
        print(f"Output written to {args.output}")
    else:
        print(output_text, end="")

    return 0


if __name__ == "__main__":
    sys.exit(main())
