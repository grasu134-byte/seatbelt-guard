"""What the analyzer thinks each command will do (no files are touched)."""
import os
import tempfile
import unittest
from pathlib import Path

from seatbelt.analyze import analyze_command


class Analyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        (cls.dir / "src").mkdir()
        (cls.dir / "src" / "a.txt").write_text("a")
        (cls.dir / "notes.txt").write_text("n")

    def kinds(self, cmd):
        return [a.kind for a in analyze_command(cmd, self.dir)]

    def test_table(self):
        cases = {
            "ls -la": [], "npm test": [], "git status": [], "echo hi >> notes.txt": [],
            "cat notes.txt | grep x": [], "python3 build.py": [],
            "rm -rf src": ["delete"], "cd src && rm a.txt": ["delete"], "echo x > notes.txt": ["modify"],
            "bash -c 'rm -rf src'": ["delete"], "echo $(rm -rf src)": ["delete"],
            "sudo -u root rm -rf src": ["delete", "security"], "Remove-Item -Recurse -Force src": ["delete"],
            "del /s /q src": ["delete"], "sed -i s/a/b/ notes.txt": ["modify"], "mv src old": ["modify"],
            "find . -name '*.tmp' -delete": ["unknown"], "ls | xargs rm": ["unknown"],
            "python3 -c \"import shutil; shutil.rmtree('src')\"": ["unknown"],
            "node -e \"require('fs').rmSync('src',{recursive:true})\"": ["unknown"],
            "terraform destroy": ["irreversible"], "psql -c 'DROP TABLE users'": ["irreversible"],
            "psql -c 'select 1'": [], "git push --force": ["irreversible"],
            "dd if=/dev/zero of=/dev/sda": ["block"], "mkfs.ext4 /dev/sdb": ["block"],
            "cat > notes.txt <<EOF\nrm -rf /\nEOF": ["modify"],           # heredoc text is not a command
        }
        for cmd, expected in cases.items():
            self.assertEqual(self.kinds(cmd), expected, cmd)


if __name__ == "__main__":
    unittest.main()
