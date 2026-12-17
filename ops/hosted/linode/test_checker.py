import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from . import check
from . import trigger


class PrivateCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.info = {"commit": "a" * 40, "run": "10", "attempt": "2"}
        self.pin = "b" * 40
        self.tag = check.tag_for(self.info)
        self.ref = "refs/tags/" + self.tag

    def test_bad_tags(self):
        self.assertEqual(check.parse(self.tag), ("a" * 40, "10", "2"))
        for tag in (
            "",
            self.tag + "\n",
            self.tag + "/../malformed",
            self.tag.upper(),
            "check-" + "0" * 40 + "-0-1",
            self.tag + "-x",
        ):
            with self.assertRaises(ValueError):
                check.parse(tag)
        with patch.object(check, "pin", return_value=self.pin), self.assertRaises(ValueError):
            check.verify(self.tag, "c" * 40)

    def test_source_filter(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as tar:
            for name in ("not-included", "../../unsafe", "package.sh", "server.mjs"):
                member = tarfile.TarInfo("we-are-agents-" + "a" * 40 + "/hosted/" + name)
                if name == "server.mjs":
                    member.type = tarfile.SYMTYPE
                tar.addfile(member, io.BytesIO())
        with self.assertRaises(ValueError):
            check.sources(data.getvalue(), "a" * 40, self.home)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_tag_push(self):
        state = {"tag": ""}
        pushed = []

        def git(directory, cmd, *args):
            if cmd == "ls-remote":
                return state["tag"]
            if cmd == "rev-parse":
                return self.pin
            if cmd == "push":
                pushed.append(args[-1])
                state["tag"] = self.pin + "\t" + self.ref

        with (
            patch.object(trigger, "HOME", self.home),
            patch.object(trigger, "git", git),
            patch.object(check, "pin", return_value=self.pin),
            patch.object(check, "current", return_value=(self.info, None, None)),
        ):
            trigger.trigger()
            trigger.trigger()
            (self.home / self.tag).unlink()
            trigger.trigger()
            self.assertEqual(pushed, [self.pin + ":" + self.ref])
            (self.home / self.tag).unlink()
            state["tag"] = "c" * 40 + "\t" + self.ref
            with self.assertRaises(ValueError):
                trigger.trigger()
            self.assertEqual(len(pushed), 1)
