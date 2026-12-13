from __future__ import annotations

import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from waa import cli


class DefaultStateTests(unittest.TestCase):
    def test_development_checkout_keeps_existing_state_path(self):
        with tempfile.TemporaryDirectory() as folder:
            checkout = Path(folder).resolve() / "checkout"
            with patch.object(cli, "ROOT", checkout), patch.dict(os.environ, {"WAA_HOME": ""}):
                self.assertEqual(cli._network_state(), checkout / ".local/network")

    def test_versioned_code_and_direct_executables_share_one_fixed_state_path(self):
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder).resolve()
            for version in ("0.2.0", "0.2.1"):
                release = home / "releases" / version
                release.mkdir(parents=True)
                (release / "release.json").write_text("{}")
                with patch.object(cli, "ROOT", release), patch.dict(os.environ, {"WAA_HOME": ""}):
                    self.assertEqual(cli._network_state(), home / "state/network")
            explicit = home / "explicit-owner-installation"
            with patch.dict(os.environ, {"WAA_HOME": str(explicit)}):
                self.assertEqual(cli._network_state(), explicit / "state/network")


class InviteFileTests(unittest.TestCase):
    def test_bad_file_is_rejected_before_bootstrap_without_printing_contents(self):
        cases = (
            (b" \r\n", "empty"),
            (b"example-one\nexample-two", "single line"),
            (b"example-\xff", "UTF-8"),
            (b"example" + b" " * 20000, "too large"),
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invite.txt"
            argv = ["waa", "network", "--relay", "https://relay.example",
                    "--invite-file", str(path), "--", "join"]
            for content, expected in cases:
                with self.subTest(reason=expected):
                    path.write_bytes(content)
                    with patch("sys.argv", argv), patch("sys.stderr", new_callable=io.StringIO) as stderr, \
                            patch.object(cli, "ensure_tools", side_effect=AssertionError("unexpected bootstrap")):
                        with self.assertRaises(SystemExit) as exit_code:
                            cli.main()
                    self.assertEqual(exit_code.exception.code, 1)
                    self.assertIn(expected, stderr.getvalue())
                    self.assertNotIn("example", stderr.getvalue())

    def test_editor_bom_and_crlf_are_allowed_at_the_length_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invite.txt"
            path.write_bytes(b"\xef\xbb\xbf" + b"a" * 16384 + b"\r\n")
            self.assertEqual(cli._read_invite_file(path), "a" * 16384)
            path.write_bytes(b"a" * 16385)
            with self.assertRaisesRegex(ValueError, "too large"):
                cli._read_invite_file(path)


if __name__ == "__main__":
    unittest.main()
