#!/usr/bin/env python
"""独立桌面窗口入口：python run_desktop.py"""

import sys

from traffic_analyzer.cli import main

if __name__ == "__main__":
    args = sys.argv[1:]
    if "--no-browser" not in args and "--browser" not in args and "--desktop" not in args:
        args = ["--desktop", *args]
    sys.exit(main(args))
