"""The file Claude Code runs for every hook event (see hooks/hooks.json)."""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def full_app_installed():
    """The full Seatbelt app has its own hook. If it's installed, step aside so nothing runs twice."""
    home = Path(os.environ.get("SEATBELT_HOME", Path.home() / ".seatbelt")).expanduser()
    app = home / "app" / "seatbelt" / "run_hook.py"
    return app.exists() and app.resolve().parent != HERE


if full_app_installed():
    sys.exit(0)
sys.path.insert(0, str(HERE.parent))
from seatbelt.hook import main  # noqa: E402

sys.exit(main())
