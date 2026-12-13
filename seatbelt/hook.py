"""
Claude Code hook adapter.

PreToolUse  (Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit)
    -> back up what's at risk, then allow / ask / deny
SessionStart (startup, resume)
    -> back up the project as a baseline (catches changes made by scripts)

Protocol (code.claude.com/docs/en/hooks): JSON on stdin; JSON on stdout with
hookSpecificOutput.permissionDecision = "ask" (reason shown to the person) or
"deny" (reason shown to the agent). No output = normal permission flow.
"""
import json
import os
import sys
import traceback

from . import analyze as A
from . import config
from . import guard
from . import snapshots as S


def pre_tool_use(event):
    tool = event.get("tool_name", "")
    data = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    project = os.environ.get("CLAUDE_PROJECT_DIR") or cwd
    session = event.get("session_id", "")
    if tool in ("Bash", "PowerShell"):
        command = data.get("command", "")
        actions = A.analyze_command(command, cwd, powershell=(tool == "PowerShell"))
    elif tool == "Read":
        from . import security
        command = f"Read {data.get('file_path') or ''}"
        actions = security.analyze_read(data, cwd) if config.load().get("security_checks", True) else []
        if not actions:
            return None                    # ordinary reads aren't logged (there are a lot of them)
    elif tool in A.EDIT_TOOLS:
        command = f"{tool} {data.get('file_path') or data.get('notebook_path') or ''}"
        actions = A.analyze_edit(tool, data, cwd)
    else:
        return None

    cfg = config.load()
    if config.paused(cfg):
        # Paused from the app: no backups and no questions, but blocks still apply.
        v = guard.decide(actions, cwd, command=command, session=session, project_dir=project,
                         dry_run=True, cfg=cfg)
        if v.decision != "block":
            if v.decision != "allow":
                guard.log({"session": session, "tool": tool, "command": command[:300], "decision": "paused",
                           "snapshot": None, "files": v.files, "bytes": v.bytes, "why": v.details})
            return None
    else:
        v = guard.decide(actions, cwd, command=command, session=session, project_dir=project, cfg=cfg)
    guard.log({"session": session, "tool": tool, "command": command[:300], "decision": v.decision,
               "snapshot": v.snapshot_id, "files": v.files, "bytes": v.bytes, "why": v.details})
    if v.decision == "block":
        notify("Seatbelt blocked a command", v.details[0] if v.details else command[:120])
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": v.agent_message}}
    if v.decision == "ask":
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                       "permissionDecisionReason": v.message}}
    return None          # allow / backed up: let Claude Code's normal permission rules apply


def notify(title, text):
    """Desktop notification (best effort, never slows the hook down)."""
    if not config.load().get("notify", True):
        return
    from . import notify as N
    N.notify(title, text)


def session_start(event):
    cfg = config.load()
    project = os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or os.getcwd()
    if config.paused(cfg):
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext":
                "Seatbelt is paused by the user: nothing is backed up right now."}}
    if not cfg["snapshot_on_session_start"] or A.is_protected(project):
        return None       # never baseline a whole home folder or drive
    try:
        snap = S.take([project], label="session start", reason="baseline when the agent session began",
                      cwd=project, session=event.get("session_id", ""),
                      max_bytes=cfg["session_snapshot_max_mb"] * 1024 ** 2,
                      exclude_dirs=cfg["exclude_dirs"], time_budget=cfg["snapshot_time_budget"])
        note = (f"Seatbelt is active: risky commands are backed up first and big or irreversible ones need "
                f"the user's approval. The project was backed up as snapshot #{snap['id']}. If something goes "
                f"wrong, tell the user they can type /seatbelt-guard:undo to restore it")
        guard.log({"session": event.get("session_id", ""), "tool": "SessionStart", "decision": "baseline",
                   "snapshot": snap["id"], "files": snap["files"], "bytes": snap["bytes"]})
    except (S.TooLarge, S.OutOfTime):
        note = "Seatbelt is active (project too large for a start-of-session backup)."
    try:
        S.prune(cfg)                     # housekeeping, cheap when nothing to do
    except Exception:
        pass
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": note}}


def main():
    raw = sys.stdin.read()
    try:
        event = json.loads(raw or "{}")
    except ValueError:
        return 0
    name = event.get("hook_event_name")
    try:
        out = pre_tool_use(event) if name == "PreToolUse" else session_start(event) if name == "SessionStart" else None
    except Exception as e:
        guard.log({"error": f"{e.__class__.__name__}: {e}", "trace": traceback.format_exc()[-1500:],
                   "event": name})
        command = (event.get("tool_input") or {}).get("command", "")
        if name == "PreToolUse" and guard.RISKY_WORDS.search(command):
            # Fail safe: if Seatbelt itself breaks on a risky-looking command, ask a human.
            out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                          "permissionDecisionReason": "🛡️ Seatbelt couldn't check this command "
                                          f"({e.__class__.__name__}), so nothing was backed up. Allow it?"}}
        else:
            out = None
    if out:
        sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
