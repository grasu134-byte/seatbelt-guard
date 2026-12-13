"""Settings. Defaults can be overridden in ~/.seatbelt/config.json."""
import json
import os
from pathlib import Path

DEFAULTS = {
    # Deleting or overwriting more than this many files asks you first.
    # Smaller changes are backed up silently and allowed (they can be undone).
    "ask_over_files": 25,
    # "snapshot": small changes are backed up and allowed.  "ask": always ask.
    "small_change_mode": "snapshot",
    # Don't try to back up more than this in one go (asks instead, with a warning).
    "max_snapshot_mb": 2048,
    # Back up the project when an agent session starts (catches changes made by
    # scripts the agent runs, which Seatbelt cannot see inside).
    "snapshot_on_session_start": True,
    "session_snapshot_max_mb": 1024,
    # Folders that can be regenerated, so they are not backed up.
    "exclude_dirs": ["node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt",
                     ".cache", ".gradle", ".tox", ".mypy_cache", ".pytest_cache",
                     ".parcel-cache", ".turbo"],
    # Housekeeping
    "keep_snapshots": 300,
    "keep_days": 30,
    "max_store_gb": 10,
    # Ask before risky-but-not-destructive things: reading or sending secrets, download-and-run,
    # sudo, things that start automatically, turning off macOS protections (see security.py).
    "security_checks": True,
    # Show a Mac notification when Seatbelt blocks something.
    "notify": True,
    # Folders Claude may never delete, change or add files to (chosen in the app).
    "protected_folders": [],
    # Watched folders: a new version is saved whenever anything (any app, you, a script)
    # adds, changes or deletes files in them. Checked every watch_every_min minutes.
    "watched_folders": [],
    "watch_every_min": 1,
    # Keep folder versions this many days (all from the last day, hourly for a week, then daily).
    "watch_keep_days": 60,
    # Never let Seatbelt fill the Mac: below this much free space it cleans up and stops saving.
    "min_free_gb": 10,
    # Ransomware tripwire: decoy files in watched folders, checked every few seconds.
    "canaries": True,
    "cleanup_frozen": False,
    # Lockbox (encrypted vault) locks itself after this many minutes.
    "lockbox_minutes": 15,
    # Off-Mac copy: {"dest": "/Volumes/Drive", "encrypted": false, "every_hours": 24}
    "offsite": {},
    "watch_max_mb": 4096,
    # Notify when at least this many files are deleted or changed in one go.
    "watch_alert_files": 50,
    # Protected folders that are also locked for every app (macOS "Locked" flag).
    "locked_folders": [],
    # Pause: 0 = protection on; a Unix time = paused until then; -1 = paused until turned back on.
    # While paused nothing is backed up or asked, but dangerous things are still blocked.
    "paused_until": 0,
    # Seconds the hook may spend backing up before it gives up and asks you.
    "snapshot_time_budget": 90,
}


def home() -> Path:
    """Where Seatbelt keeps its backups and log (outside every project)."""
    return Path(os.environ.get("SEATBELT_HOME", Path.home() / ".seatbelt")).expanduser()


def load() -> dict:
    cfg = dict(DEFAULTS)
    path = home() / "config.json"
    if path.exists():
        try:
            cfg.update(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
    return cfg


def paused(cfg=None):
    """Is protection paused right now? Returns False, or the time it ends (-1 = until resumed)."""
    cfg = cfg or load()
    try:
        until = float(cfg.get("paused_until") or 0)
    except (TypeError, ValueError):
        return False
    if until == -1:
        return -1
    import time
    return until if until > time.time() else False
