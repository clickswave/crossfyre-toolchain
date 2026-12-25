#!/usr/bin/env python3
"""Check that no build compiles an rsa before 0.10.0.

ci.yml's audit job ignores RUSTSEC-2023-0071, which covers every rsa before
0.10.0, not only 0.9, and a pre-release of 0.10.0 is before it. The ignore holds
only while nothing here compiles one. This lists every package compiled, tests
included, with every feature on every target, and fails on any rsa below 0.10.0.
The ignore, and this script, can go once rsa 0.9 leaves the lock file.

Exit codes: 0 = none is compiled, 1 = one is, anything else = cargo tree failed.
"""
import re
import subprocess
import sys

TREE = ["cargo", "tree", "--locked", "--workspace", "--all-features",
        "--target", "all", "-e", "normal,build,dev", "--prefix", "none", "-f", "{p}",
        "--color", "never"]
OLD_RSA = re.compile(r"^rsa v0\.(?:[0-9]\.|10\.0-)")
# cargo tree puts this after a package it has listed before.
REPEATED = " (*)"


def old_rsa(listing):
    """The rsa packages below 0.10.0 in a cargo tree listing, each named once."""
    return sorted({line.removesuffix(REPEATED) for line in listing.splitlines()
                   if OLD_RSA.match(line)})


def compiled_packages():
    tree = subprocess.run(TREE, stdout=subprocess.PIPE, text=True)
    if tree.returncode:
        sys.exit(tree.returncode)
    return tree.stdout


def main():
    old = old_rsa(compiled_packages())
    if not old:
        return 0
    print("\n".join(old))
    print("::error::rsa before 0.10.0 is now compiled; move what builds it to a 0.10 "
          "release rather than keep ignoring RUSTSEC-2023-0071")
    return 1


if __name__ == "__main__":
    sys.exit(main())
