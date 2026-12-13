"""
The decision: given what an action will destroy, back it up and decide
  allow   nothing at risk
  backup  small change: backed up, then allowed (can be undone)
  ask     big / unclear / can't-be-undone: backed up when possible, then YOU decide
  block   never allowed
and explain it in plain language.
"""
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import analyze as A
from . import config
from . import snapshots as S


@dataclass
class Verdict:
    decision: str                       # allow | backup | ask | block
    message: str = ""                   # for the person (shown in the prompt / terminal)
    agent_message: str = ""             # for the agent (when blocked)
    snapshot_id: int = None
    files: int = 0
    bytes: int = 0
    details: list = field(default_factory=list)


def _size(n):
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            if unit == "bytes":
                return "1 byte" if n == 1 else f"{n:,.0f} bytes"
            return f"{n:,.1f} {unit}"
        n /= 1024


def _friendly(path):
    """'/home/ana' -> 'your home folder', '/' -> 'your whole computer'."""
    p = os.path.abspath(path)
    home = os.path.abspath(Path.home())
    if p in ("/", "C:\\") or (len(p) <= 3 and p.endswith(":\\")):
        return "your whole computer"
    if p == home:
        return "your home folder"
    if os.path.dirname(p) == home:
        return f"your {os.path.basename(p)} folder"
    if p == os.path.abspath(config.home()):
        return "Seatbelt's backups"
    return p


def _where(paths, cwd):
    names = []
    for p in paths[:3]:
        try:
            rel = os.path.relpath(p, cwd)
            if rel == ".":
                rel = f"this folder ({Path(cwd).name})"
            names.append(rel if not rel.startswith("..") else str(p))
        except ValueError:
            names.append(str(p))
    extra = f" and {len(paths) - 3} more" if len(paths) > 3 else ""
    return ", ".join(names) + extra


def _targets(actions):
    """Which paths need backing up, using git's own file lists for git operations."""
    out = []
    for a in actions:
        if a.kind not in ("delete", "modify", "unknown"):
            continue
        if a.git_root is not None and not a.paths:
            out += A.git_dirty_files(a.git_root)
        out += a.paths
    seen, uniq = set(), []
    for p in out:
        k = os.path.abspath(p)
        if k not in seen and os.path.lexists(p):
            seen.add(k)
            uniq.append(Path(p))
    return uniq


def decide(actions, cwd, command="", session="", project_dir=None, dry_run=False, cfg=None):
    cfg = cfg or config.load()
    cwd = Path(cwd)
    if not actions:
        return Verdict("allow")

    # 1. Never allowed.
    blocks = [a.desc for a in actions if a.kind == "block"]
    for a in actions:
        if a.kind in ("delete", "modify", "unknown"):
            for p in a.paths:
                prot = A.is_protected(p, include_personal=a.kind != "unknown")
                if prot:
                    blocks.append(f"would {'delete' if a.kind != 'modify' else 'change'} {_friendly(prot)}")
                    continue
                mine = A.in_user_protected(p, cfg.get("protected_folders") or [])
                if mine:
                    blocks.append(f"would {'delete' if a.kind != 'modify' else 'change'} something in "
                                  f"{_friendly(mine)}, which you protected")
    if blocks:
        why = "; ".join(dict.fromkeys(blocks))
        return Verdict("block",
                       message=f"🛑 Seatbelt blocked this: it {why}.",
                       agent_message=f"Seatbelt blocked this command because it {why}. This is never "
                                     f"allowed for an agent. If the user really wants this, they must do it "
                                     f"themselves. Do not try to work around this block.",
                       details=list(dict.fromkeys(blocks)))

    irreversible = list(dict.fromkeys(a.desc for a in actions if a.kind == "irreversible"))
    security = list(dict.fromkeys(a.desc for a in actions if a.kind == "security"))
    unknown = [a for a in actions if a.kind == "unknown"]
    deletes = any(a.kind in ("delete", "unknown") for a in actions)
    targets = _targets(actions)

    # 2. Measure what's at stake.
    too_large, files, total, skipped, items = False, 0, 0, [], []
    max_bytes = cfg["max_snapshot_mb"] * 1024 ** 2
    try:
        items, files, total, skipped = S.scan(targets, cfg["exclude_dirs"], max_bytes)
    except S.TooLarge as e:
        too_large, total = True, e.args[0]

    # Links/junctions inside the targets that lead OUTSIDE them. Seatbelt never follows
    # them, but some delete tools do (this is how one agent deleted 48,000 files).
    outside_links = []
    roots = [os.path.abspath(t) for t in targets]
    for p, kind, _ in items:
        if kind == "link" and os.path.abspath(p) not in roots:
            try:
                real = os.path.realpath(p)
            except OSError:
                continue
            if os.path.isdir(real) and not any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in roots):
                outside_links.append(f"{os.path.relpath(p, cwd) if not os.path.isabs(os.path.relpath(p, cwd)) else p} → {real}")

    if not targets and not irreversible and not unknown and not security:
        return Verdict("allow")                     # nothing that exists will be touched

    git_history = any(p.name == ".git" or ".git" in p.parts for p in targets)
    project_gone = project_dir and any(os.path.abspath(p) == os.path.abspath(project_dir) for p in targets)
    big = files > cfg["ask_over_files"]
    level = "ask" if (irreversible or security or unknown or big or git_history or project_gone or too_large
                      or (outside_links and deletes) or cfg["small_change_mode"] == "ask") else "backup"

    # 3. Back up first.
    sid, backed_up, backup_note = None, False, ""
    if targets and not too_large and not dry_run:
        try:
            snap = S.take(targets, label="before agent action", reason="; ".join(a.desc for a in actions)[:300],
                          command=command[:2000], cwd=cwd, session=session, max_bytes=max_bytes,
                          exclude_dirs=cfg["exclude_dirs"], time_budget=cfg["snapshot_time_budget"])
            sid, backed_up = snap["id"], True
        except S.OutOfTime:
            backup_note = "backing up took too long"
        except S.TooLarge:
            too_large = True
        except OSError as e:
            backup_note = f"backup failed ({e.__class__.__name__})"
    if targets and not backed_up and not dry_run:
        level = "ask"

    # 4. Explain.
    lines = []
    verb = "permanently delete" if deletes else "overwrite or change"
    what = f"{files:,} file{'s' if files != 1 else ''}" + (f" ({_size(total)})" if total else "")
    if too_large:
        what = f"more than {_size(max_bytes)} of files"
    known = [a for a in actions if a.kind in ("delete", "modify")]
    if targets and known:
        lines.append(f"This will {verb} {what} in {_where(targets, cwd)}"
                     + (" — including your Git history" if git_history else "")
                     + (" — your whole project folder" if project_gone else "") + ".")
    for u in unknown:
        lines.append(f"This deletes files in {_where(u.paths, cwd)} ({u.desc}), and Seatbelt can't tell "
                     f"in advance exactly which ones."
                     + (f" Everything there could be affected: {what}." if not known and targets else ""))
    for d in irreversible:
        lines.append(f"It {d}. Seatbelt can't back this up or undo it.")
    for d in security:
        lines.append(f"🔐 Security: it {d}.")
    if outside_links and deletes:
        lines.append(f"Careful: it contains link(s) to folders OUTSIDE ({'; '.join(outside_links[:3])}). "
                     f"Some delete tools follow links, and those folders are NOT backed up.")
    if skipped:
        lines.append(f"Not backed up (can be regenerated): {_where([Path(s) for s in skipped], cwd)}.")
    if backed_up:
        lines.append(f"✅ Backed up first as snapshot #{sid}. To undo: type /seatbelt-guard:undo")
    elif targets and dry_run:
        lines.append("(check only: nothing was backed up)")
    elif targets:
        reason = "it is too large" if too_large else backup_note or "of an error"
        lines.append(f"⚠️ NOT backed up because {reason}.")
    head = "🛡️ Seatbelt: " if level == "ask" else "🛡️ Seatbelt (backed up automatically): "
    return Verdict(level, message=head + " ".join(lines), snapshot_id=sid, files=files, bytes=total,
                   details=[a.desc for a in actions])


def log(event):
    try:
        root = config.home()
        root.mkdir(parents=True, exist_ok=True)
        event["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(root / "log.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    except OSError:
        pass


RISKY_WORDS = re.compile(r"\b(rm|del|rd|rmdir|remove-item|drop|delete|destroy|truncate|reset|clean|format|"
                         r"mkfs|dd|shred|purge|prune|wipe)\b", re.I)
