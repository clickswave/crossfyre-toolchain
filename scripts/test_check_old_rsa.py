#!/usr/bin/env python3
"""Tests for check_old_rsa.py. Run: python3 -I scripts/test_check_old_rsa.py"""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_old_rsa as cor  # noqa: E402


def write_crate(root, name, version, *needs):
    os.makedirs(os.path.join(root, name, "src"))
    open(os.path.join(root, name, "src", "lib.rs"), "w").close()
    with open(os.path.join(root, name, "Cargo.toml"), "w") as f:
        f.write(f'[package]\nname = "{name}"\nversion = "{version}"\n[dependencies]\n')
        f.writelines(f'{need} = {{ path = "../{need}" }}\n' for need in needs)


def exit_code(listing):
    with mock.patch.object(cor, "compiled_packages", return_value=listing), \
            contextlib.redirect_stdout(io.StringIO()):
        return cor.main()


class OldRsa(unittest.TestCase):
    def test_every_rsa_before_0_10_0_is_found(self):
        for version in ("0.0.1", "0.8.2", "0.9.10", "0.10.0-pre.2", "0.10.0-rc.9"):
            with self.subTest(version):
                listing = f"rand v0.9.1\nrsa v{version}\nsha2 v0.11.0\n"
                self.assertEqual(cor.old_rsa(listing), [f"rsa v{version}"])
                self.assertEqual(exit_code(listing), 1)

    def test_rsa_from_0_10_0_on_passes(self):
        for version in ("0.10.0", "0.10.1-rc.1", "0.10.3", "0.11.0", "1.0.0"):
            with self.subTest(version):
                listing = f"rsa v{version}\nrsa v{version} (*)\n"
                self.assertEqual(cor.old_rsa(listing), [])
                self.assertEqual(exit_code(listing), 0)

    def test_a_repeated_package_is_found_and_named_once(self):
        self.assertEqual(cor.old_rsa("rsa v0.9.10 (*)\n"), ["rsa v0.9.10"])
        self.assertEqual(cor.old_rsa("rsa v0.9.10\nrsa v0.8.2\nrsa v0.9.10 (*)\n"),
                         ["rsa v0.8.2", "rsa v0.9.10"])

    def test_a_repeat_is_named_once_when_cargo_is_told_to_colour(self):
        with tempfile.TemporaryDirectory() as root:
            write_crate(root, "digest", "1.0.0")
            write_crate(root, "rsa", "0.9.10", "digest")
            write_crate(root, "one", "1.0.0", "rsa")
            write_crate(root, "two", "1.0.0", "rsa")
            with open(os.path.join(root, "Cargo.toml"), "w") as f:
                f.write('[workspace]\nresolver = "2"\nmembers = ["one", "two"]\n')
            subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root, check=True,
                           stderr=subprocess.DEVNULL)
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(root)
            with mock.patch.dict(os.environ, CARGO_TERM_COLOR="always"):
                listing = cor.compiled_packages()
            self.assertGreater(listing.count("rsa v0.9.10"), 1)
            self.assertEqual(len(cor.old_rsa(listing)), 1, listing)

    def test_another_crate_with_rsa_in_its_name_passes(self):
        self.assertEqual(cor.old_rsa("rsa-export v0.3.3\njwt-rsa v0.9.0\n"), [])

    def test_a_cargo_tree_that_fails_fails_the_check(self):
        with mock.patch.object(cor, "TREE", [sys.executable, "-c", "raise SystemExit(101)"]):
            with self.assertRaises(SystemExit) as stopped:
                cor.main()
        self.assertEqual(stopped.exception.code, 101)


if __name__ == "__main__":
    unittest.main()
