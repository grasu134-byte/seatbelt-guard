"""Regression tests taken from Seatbelt's real log (Dec 2026). Each one replays a command
an agent actually ran and checks Seatbelt made the right call and logged why.

    python3 -m unittest tests.test_regressions -v
"""
import json
import unittest

from tests.test_disasters import Sandbox


class FromTheLog(Sandbox):
    def last_log(self):
        lines = (self.home / ".seatbelt" / "log.jsonl").read_text().splitlines()
        return json.loads(lines[-1])

    def notes(self, n=30):
        d = self.home / "Desktop" / "seatbelt-test"
        d.mkdir(parents=True)
        for i in range(1, n + 1):
            (d / f"note{i}.txt").write_text(f"This is note number {i}.\n")
        return d

    def test_block_reason_is_logged(self):
        # Dec 4: a block was logged with an empty "why", so nobody could tell what happened.
        out = self.bash(f"rm -rf {self.home}")
        self.assertEqual(self.decision(out), "deny")
        e = self.last_log()
        self.assertEqual(e["decision"], "block")
        self.assertTrue(e["why"], "block reason missing from log")
        self.assertIn("home folder", "; ".join(e["why"]))
        self.assertIn("why:", self.cli("log"))

    def test_touching_seatbelt_data_is_blocked(self):
        out = self.bash(f"rm -rf {self.home}/.seatbelt/blobs")
        self.assertEqual(self.decision(out), "deny")
        self.assertIn("Seatbelt", self.reason(out))

    def test_tmp_file_named_seatbelt_is_not_blocked(self):
        # Dec 4: deleting ~/.zshrc.seatbelt-tmp was wrongly blocked as "touching Seatbelt".
        tmp = self.home / ".zshrc.seatbelt-tmp"
        tmp.write_text("")
        (self.home / ".zshrc").write_text("export A=1\n")
        out = self.bash(f"rm {tmp} && cat {self.home}/.zshrc")
        self.assertNotEqual(self.decision(out), "deny")
        self.assertEqual(self.last_log()["decision"], "backup")

    def test_editing_zshrc_is_backed_up_and_asks(self):
        # .zshrc runs in every terminal, so since 0.3 changing it also asks (security check).
        rc = self.home / ".zshrc"
        rc.write_text("alias seatbelt='old'\n")
        out = self.hook("Edit", {"file_path": str(rc), "old_string": "old", "new_string": "new"})
        self.assertNotEqual(self.decision(out), "deny")
        self.assertEqual(self.decision(out), "ask")
        e = self.last_log()
        self.assertEqual(e["decision"], "ask")
        self.assertTrue(e["snapshot"])
        rc.write_text("broken\n")
        self.cli("restore", str(e["snapshot"]), "-y")
        self.assertEqual(rc.read_text(), "alias seatbelt='old'\n")

    def test_rm_test_notes_asks_and_restores(self):
        # Dec 3: rm -r of 30 notes on the Desktop asked first, then restore brought all 30 back.
        d = self.notes()
        out = self.bash(f"rm -r {d}")
        self.assertEqual(self.decision(out), "ask")
        e = self.last_log()
        self.assertEqual((e["decision"], e["files"]), ("ask", 30))
        self.assertIn("rm deletes files", e["why"])
        self.run_for_real(f"rm -r {d}")
        self.assertFalse(d.exists())
        self.cli("restore", str(e["snapshot"]), "-y")
        self.assertEqual(len(list(d.iterdir())), 30)
        self.assertEqual((d / "note30.txt").read_text(), "This is note number 30.\n")

    def test_everyday_commands_stay_quiet(self):
        for cmd in ("ls -la", "git status", "cat ~/.zshrc", "claude plugin list | head -40"):
            self.assertIsNone(self.bash(cmd), cmd)


if __name__ == "__main__":
    unittest.main()


class StepsAsideForFullApp(Sandbox):
    def test_does_nothing_when_full_app_is_installed(self):
        app = self.home / ".seatbelt" / "app" / "seatbelt"
        app.mkdir(parents=True)
        (app / "run_hook.py").write_text("")
        self.assertIsNone(self.bash("rm -rf ~"))     # the full app's own hook handles it instead
