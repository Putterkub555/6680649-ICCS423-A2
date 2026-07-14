#!/usr/bin/env python3
# run with: python3 src/tool.py <file> [options]

import sys

from ioc_extractor.cli import main

if __name__ == "__main__":
    sys.exit(main())
