#!/usr/bin/env python3
"""Entry point: run with `python3 src/tool.py <file> [options]`."""

import sys

from ioc_extractor.cli import main

if __name__ == "__main__":
    sys.exit(main())
