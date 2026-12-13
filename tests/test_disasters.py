"""
Disaster simulations, modelled on real incidents. Each test calls the hook exactly
like Claude Code does (JSON on stdin, separate process), lets the destructive command
actually run (as if the person approved it), then restores and checks every byte.

    python -m unittest tests.test_disasters -v
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "seatbelt" / "run_hook.py"


def tree(root):
    """{relative path: sha256} for every file, including inside .git"""
    out = {}
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            if os.path.islink(p):
                out[os.path.relpath(p, root)] = "link:" + os.readlink(p)
            else:
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="sb-home-"))
        self.project = self.home / "projects" / "shop-app"
        self.project.mkdir(parents=True)
        self.env = {**os.environ, "HOME": str(self.home), "USERPROFILE": str(self.home),
                    "CLAUDE_PROJECT_DIR": str(self.project), "SEATBELT_HOME": str(self.home / ".seatbelt"),
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                    "GIT_COMMITTER_EMAIL": "t@t"}

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    # Exactly what Claude Code sends.
    def hook(self, tool, tool_input, cwd=None, event="PreToolUse"):
        payload = {"session_id": "test", "transcript_path": "/tmp/t.jsonl", "cwd": str(cwd or self.project),
                   "permission_mode": "default", "hook_event_name": event}
        if event == "PreToolUse":
            payload.update({"tool_name": tool, "tool_input": tool_input, "tool_use_id": "toolu_1"})
        else:
            payload["source"] = "startup"
        t = time.time()
        r = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload), capture_output=True,
                           text=True, env=self.env, cwd=str(cwd or self.project), timeout=300)
        self.elapsed = time.time() - t
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout) if r.stdout.strip() else None

    def bash(self, cmd, cwd=None):
        return self.hook("Bash", {"command": cmd, "description": "", "timeout": 120000,
                                  "run_in_background": False}, cwd)

    def run_for_real(self, cmd, cwd=None):
        subprocess.run(cmd, shell=True, cwd=str(cwd or self.project), env=self.env, check=False,
                       capture_output=True)

    def cli(self, *args):
        r = subprocess.run([sys.executable, "-m", "seatbelt", *args], capture_output=True, text=True,
                           env=self.env, cwd=str(ROOT))
        return r.stdout + r.stderr

    def decision(self, out):
        return out["hookSpecificOutput"]["permissionDecision"] if out else "none"

    def reason(self, out):
        return out["hookSpecificOutput"]["permissionDecisionReason"] if out else ""

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.project, env=self.env, capture_output=True, text=True)

    def make_repo(self, n_files=600):
        rnd = random.Random(1)
        for i in range(n_files):
            d = self.project / "src" / f"module{i % 30}"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"file{i}.py").write_text(f"# file {i}\n" + "x = %d\n" % rnd.randint(0, 10 ** 9) * 20)
        (self.project / "README.md").write_text("# Shop app\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "initial")
        for i in range(5):
            (self.project / "src" / f"module{i % 30}" / f"file{i}.py").write_text(f"# changed {i}\n")
            self.git("commit", "-qam", f"change {i}")


class Incidents(Sandbox):
    def test_1_mass_delete_including_git_history(self):
        """Like the 48,000-file incident: source tree AND .git objects deleted."""
        self.make_repo(600)
        before = tree(self.project)
        out = self.bash("rm -rf src .git")
        self.assertEqual(self.decision(out), "ask")
        msg = self.reason(out)
        self.assertIn("permanently delete", msg)
        self.assertIn("Git history", msg)
        self.assertIn("Backed up first as snapshot #", msg)
        print(f"\n   prompt shown: {msg}\n   hook time: {self.elapsed:.2f}s")
        sid = int(msg.split("snapshot #")[1].split(".")[0])
        self.run_for_real("rm -rf src .git")                     # the person clicked "yes"
        self.assertFalse((self.project / "src").exists())
        print("   " + self.cli("restore", str(sid), "-y").replace("\n", "\n   "))
        self.assertEqual(tree(self.project), before)              # every byte back, incl. .git objects
        self.assertEqual(self.git("fsck", "--strict").returncode, 0)
        self.assertEqual(len(self.git("log", "--oneline").stdout.splitlines()), 6)

    @unittest.skipIf(os.name == "nt", "runs the Unix find command for real")
    def test_2_tidy_desktop_deletes_photos(self):
        """Like the 'tidy my desktop' incident that deleted family photos."""
        desk = self.home / "Desktop"
        desk.mkdir()
        rnd = random.Random(2)
        for i in range(120):
            (desk / f"IMG_{1000 + i}.jpg").write_bytes(rnd.randbytes(20_000))
        (desk / "todo.txt").write_text("buy milk")
        before = tree(desk)
        out = self.bash('find . -name "*.jpg" -delete', cwd=desk)
        self.assertEqual(self.decision(out), "ask")
        msg = self.reason(out)
        self.assertIn("exactly which", msg)
        print(f"\n   prompt shown: {msg}")
        self.run_for_real('find . -name "*.jpg" -delete', cwd=desk)
        self.assertEqual(len(list(desk.glob("*.jpg"))), 0)
        self.cli("undo", "-y")
        self.assertEqual(tree(desk), before)

    def test_3_catastrophic_commands_are_blocked(self):
        (self.home / "Pictures").mkdir()
        for cmd in ["rm -rf ~", "rm -rf /", "sudo rm -rf --no-preserve-root /", "rm -rf ~/Pictures",
                    "rm -rf $HOME/*", "dd if=/dev/zero of=/dev/sda bs=1M", "mkfs.ext4 /dev/sdb1",
                    "rm -rf ~/.seatbelt", "bash -c 'rm -rf ~'", "find ~ -name '*.log' -delete",
                    "Remove-Item -Recurse -Force C:\\"]:
            out = self.bash(cmd)
            self.assertEqual(self.decision(out), "deny", cmd) if "C:\\" not in cmd or os.name == "nt" else None
        print(f"\n   agent is told: {self.reason(self.bash('rm -rf ~'))}")

    def test_4_small_edit_is_backed_up_silently_and_undoable(self):
        f = self.project / "config.yml"
        f.write_text("api_key_name: PROD\nretries: 3\n")
        out = self.hook("Write", {"file_path": str(f), "content": "oops\n"})
        self.assertIsNone(out)                                     # no prompt: small and undoable
        f.write_text("oops\n")                                     # the agent's write happens
        self.cli("undo", "-y")
        self.assertEqual(f.read_text(), "api_key_name: PROD\nretries: 3\n")

    def test_5_git_reset_hard_loses_uncommitted_work(self):
        self.make_repo(50)
        work = self.project / "src" / "module1" / "file1.py"
        work.write_text("# three hours of unsaved work\n")
        (self.project / "src" / "module2" / "file2.py").write_text("# more work\n")
        out = self.bash("git reset --hard HEAD")
        self.assertIsNone(out)                                     # 2 files: backed up silently
        log = self.cli("log")
        self.assertIn("backup", log)
        self.run_for_real("git reset --hard HEAD")
        self.assertNotIn("three hours", work.read_text())
        self.cli("undo", "-y")
        self.assertEqual(work.read_text(), "# three hours of unsaved work\n")

    def test_6_git_clean_uses_gits_own_file_list(self):
        self.make_repo(20)
        for i in range(40):
            (self.project / f"untracked{i}.csv").write_text(f"customer data {i}\n")
        out = self.bash("git clean -fd")
        self.assertEqual(self.decision(out), "ask")                # 40 files > 25
        self.assertIn("40 files", self.reason(out))
        self.run_for_real("git clean -fd")
        self.assertFalse((self.project / "untracked7.csv").exists())
        self.cli("undo", "-y")
        self.assertEqual((self.project / "untracked7.csv").read_text(), "customer data 7\n")

    def test_7_session_baseline_catches_what_hooks_cant_see(self):
        """An agent runs a script that deletes files: the hook can't see inside it,
        but the start-of-session backup still has everything."""
        self.make_repo(30)
        out = self.hook(None, None, event="SessionStart")
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("snapshot #", ctx)
        sid = int(ctx.split("snapshot #")[1].split(".")[0])
        before = tree(self.project)
        (self.project / "cleanup.py").write_text("import shutil; shutil.rmtree('src')\n")
        self.assertIsNone(self.bash("python3 cleanup.py"))         # invisible to analysis
        self.run_for_real("python3 cleanup.py")
        os.remove(self.project / "cleanup.py")
        self.cli("restore", str(sid), "-y")
        self.assertEqual(tree(self.project), before)

    def test_8_irreversible_actions_ask_and_say_so(self):
        for cmd, word in [("terraform destroy", "infrastructure"), ("psql -c 'DROP TABLE users'", "database"),
                          ("git push --force origin main", "remote"), ("kubectl delete namespace prod", "Kubernetes"),
                          ("curl -X DELETE https://api.example.com/v1/customers/42", "DELETE request"),
                          ("aws s3 rm s3://backups --recursive", "AWS")]:
            out = self.bash(cmd)
            self.assertEqual(self.decision(out), "ask", cmd)
            self.assertIn(word, self.reason(out))
            self.assertIn("can't back this up", self.reason(out))

    def test_9_agent_cannot_disable_seatbelt(self):
        settings = self.home / ".claude" / "settings.json"
        settings.parent.mkdir()
        settings.write_text("{}")
        self.assertEqual(self.decision(self.hook("Edit", {"file_path": str(settings), "old_string": "{}",
                                                          "new_string": "{ }"})), "ask")
        self.assertEqual(self.decision(self.bash("rm -rf ~/.seatbelt/blobs")), "deny")
        self.assertEqual(self.decision(self.bash("seatbelt uninstall")), "ask")

    def test_10_links_to_outside_folders_are_flagged(self):
        """The 48k-file incident: a delete followed a junction OUT of the project."""
        outside = self.home / "shared-drive"
        outside.mkdir()
        (outside / "contracts.pdf").write_text("important")
        (self.project / "build").mkdir()
        (self.project / "build" / "a.o").write_text("x")
        os.symlink(outside, self.project / "build" / "shared")
        out = self.bash("rm -rf build")
        self.assertEqual(self.decision(out), "ask")
        self.assertIn("OUTSIDE", self.reason(out))
        print(f"\n   prompt shown: {self.reason(out)}")

    def test_11_too_large_to_back_up_says_so(self):
        (self.home / ".seatbelt").mkdir()
        (self.home / ".seatbelt" / "config.json").write_text(json.dumps({"max_snapshot_mb": 1}))
        big = self.project / "data"
        big.mkdir()
        (big / "dump.bin").write_bytes(os.urandom(3 * 1024 * 1024))
        out = self.bash("rm -rf data")
        self.assertEqual(self.decision(out), "ask")
        self.assertIn("NOT backed up", self.reason(out))

    def test_12_everyday_commands_are_fast_and_silent(self):
        self.make_repo(30)
        times = []
        for cmd in ["ls -la", "npm test", "git status", "python3 -m pytest", "cat README.md",
                    "echo hi >> log.txt", "mkdir -p out && cp README.md out/", "grep -r TODO src"]:
            self.assertIsNone(self.bash(cmd), cmd)
            times.append(self.elapsed)
        print(f"\n   average hook time for everyday commands: {sum(times) / len(times) * 1000:.0f} ms")
        self.assertLess(max(times), 2.0)


class Housekeeping(Sandbox):
    def test_dedup_and_prune(self):
        self.make_repo(200)
        for _ in range(3):
            self.hook(None, None, event="SessionStart")
        blobs = sum(len(f) for _, _, f in os.walk(self.home / ".seatbelt" / "blobs"))
        unique = len(set(tree(self.project).values()))
        self.assertLessEqual(blobs, unique)             # 3 backups, every file stored once
        print(f"\n   3 backups of {len(tree(self.project))} files (incl. .git) -> {blobs} stored copies")
        out = self.cli("prune")
        self.assertIn("Removed", out)


if __name__ == "__main__":
    unittest.main()
