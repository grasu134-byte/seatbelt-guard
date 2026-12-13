"""A small notification when Seatbelt blocks something. Mac only; elsewhere it does nothing.
Runs the built-in macOS `osascript` command; nothing is sent over the network."""
import os
import subprocess
import sys


def notify(title, text):
    if os.environ.get("SEATBELT_QUIET") or sys.platform != "darwin":
        return
    esc = lambda s: str(s).replace("\\", "\\\\").replace('"', '\\"')[:200]
    try:
        subprocess.Popen(["osascript", "-e", f'display notification "{esc(text)}" with title "{esc(title)}"'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass
