"""Single-file CLI. Never print arguments, input bytes or exception text."""

import json
import os
import stat
import sys

from .reader import summarize


def main() -> int:
    args = sys.argv[1:]
    if args in (["--help"], ["-h"]):
        print("Usage: sun-fsk FILE  (local PCAP or PCAPNG; counts only)")
        return 0
    if len(args) != 1 or args[0].startswith("-"):
        print("Usage: sun-fsk FILE", file=sys.stderr)
        return 2
    try:
        flags = (
            os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        if not stat.S_ISREG(os.lstat(args[0]).st_mode):
            raise ValueError
        with open(args[0], "rb", opener=lambda path, _: os.open(path, flags)) as src:
            if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                raise ValueError
            counts = summarize(src)
    except (OSError, ValueError):
        print("Cannot read a supported capture.", file=sys.stderr)
        return 2
    print(json.dumps(counts, sort_keys=True))
    return int(counts["rejected"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
