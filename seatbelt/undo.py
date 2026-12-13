"""
Seatbelt Guard, the free Claude Code plugin. Run with: python3 <plugin folder>/seatbelt/undo.py <command>

status              is it on? how many backups? how much space?
list                recent backups
show 17             what's in backup #17 and what changed since
restore 17          put everything back as it was in #17   [--path src] [--exact] [--dry-run] [-y]
undo                restore the most recent backup
log                 what Seatbelt allowed, backed up, asked about or blocked
check "rm -rf src"  what would happen (nothing is run or backed up)
prune               delete old backups
"""
import argparse
import json
import os
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    __package__ = "seatbelt"

from seatbelt import analyze as A  # noqa: E402
from seatbelt import config  # noqa: E402
from seatbelt import guard  # noqa: E402
from seatbelt import snapshots as S  # noqa: E402

def _when(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _count(files, folders):
    parts = [f"{files:,} file{'s' if files != 1 else ''}"]
    if folders:
        parts.append(f"{folders:,} folder{'s' if folders != 1 else ''}")
    return " and ".join(parts)


def _confirm(prompt):
    try:
        return input(prompt + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False



def main(argv=None):
    ap = argparse.ArgumentParser(prog="seatbelt", description="Seatbelt Guard: back up first, ask before big "
                                 "or irreversible actions, undo anything.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p = sub.add_parser("list"); p.add_argument("-n", type=int, default=20)
    p = sub.add_parser("show"); p.add_argument("id", type=int)
    p = sub.add_parser("restore"); p.add_argument("id", type=int); p.add_argument("--path")
    p.add_argument("--exact", action="store_true", help="also remove files created since the backup")
    p.add_argument("--dry-run", action="store_true"); p.add_argument("-y", "--yes", action="store_true")
    p = sub.add_parser("undo"); p.add_argument("-y", "--yes", action="store_true")
    p = sub.add_parser("log"); p.add_argument("-n", type=int, default=20)
    p = sub.add_parser("check"); p.add_argument("command"); p.add_argument("--cwd", default=".")
    sub.add_parser("prune")
    args = ap.parse_args(argv)

    if args.cmd == "status":
        snaps = S.list_snapshots(1)
        print(f"Seatbelt Guard is on. Backups stored in {config.home()}: {len(S.list_snapshots(100000))} "
              f"snapshot(s), {guard._size(S.store_size())} on disk")
        if snaps:
            print(f"Latest: #{snaps[0]['id']} {_when(snaps[0]['created'])} — {snaps[0]['label']}")
        return 0

    if args.cmd == "list":
        rows = S.list_snapshots(args.n)
        if not rows:
            print("No backups yet.")
        for r in rows:
            cmd = (r["command"] or r["reason"] or "").replace("\n", " ")
            print(f"#{r['id']:<5} {_when(r['created'])}  {r['files']:>7,} files {guard._size(r['bytes']):>10}  "
                  f"{r['label']}: {cmd[:60]}")
        return 0

    if args.cmd == "show":
        snap = S.get(args.id)
        if not snap:
            print(f"No snapshot #{args.id}")
            return 1
        print(f"Snapshot #{snap['id']} — {_when(snap['created'])} — {snap['label']}")
        if snap["command"]:
            print(f"Taken before: {snap['command'][:300]}")
        print(f"Contains: {snap['files']:,} files ({guard._size(snap['bytes'])}) from {', '.join(snap['roots'][:5])}")
        diff = S.compare(args.id)
        print(f"Since then: {len(diff['missing'])} missing, {len(diff['changed'])} changed, {diff['same']} unchanged")
        for p in (diff["missing"] + diff["changed"])[:15]:
            print(f"   {'missing ' if p in diff['missing'] else 'changed '} {p}")
        return 0

    if args.cmd in ("restore", "undo"):
        sid = args.id if args.cmd == "restore" else S.latest_id()
        if sid is None:
            print("No backups yet.")
            return 1
        plan = S.restore(sid, getattr(args, "path", None), getattr(args, "exact", False), dry_run=True)
        n, r = len(plan["restore"]), len(plan["remove"])
        if not n and not r:
            print(f"Nothing to do: everything already matches snapshot #{sid}.")
            return 0
        print(f"Restoring snapshot #{sid} will bring back {_count(plan['files'], plan['folders'])}"
              + (f" and remove {r} newer file(s)" if r else "") + ":")
        for p in (plan["restore"] + plan["remove"])[:10]:
            print("   " + p)
        if getattr(args, "dry_run", False):
            return 0
        if not args.yes and not _confirm("Go ahead?"):
            print("Cancelled.")
            return 1
        res = S.restore(sid, getattr(args, "path", None), getattr(args, "exact", False))
        print(f"✅ Restored {_count(res['restored'], res['folders'])}." + (f" Removed {res['removed']} newer file(s)." if res['removed'] else "")
              + (f"\n   Your files as they were just now are saved as snapshot #{res['safety_id']}, "
                 f"in case you want this back." if res["safety_id"] else ""))
        return 0

    if args.cmd == "log":
        path = config.home() / "log.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()[-args.n:] if path.exists() else []
        icons = {"allow": "·", "backup": "💾", "ask": "❓", "block": "🛑", "baseline": "📸"}
        for line in lines:
            e = json.loads(line)
            if "error" in e:
                print(f"{e['time']}  ⚠️  internal error: {e['error']}")
                continue
            snap = f" → #{e['snapshot']}" if e.get("snapshot") else ""
            print(f"{e['time']}  {icons.get(e.get('decision'), '?')} {e.get('decision', ''):<8} "
                  f"{(e.get('command') or e.get('tool', ''))[:70]}{snap}")
            if e.get("decision") in ("block", "ask") and e.get("why"):
                print(f"{'':21}  why: {'; '.join(e['why'])}")
        return 0

    if args.cmd == "check":
        actions = A.analyze_command(args.command, os.path.abspath(args.cwd))
        v = guard.decide(actions, os.path.abspath(args.cwd), args.command, dry_run=True)
        print({"allow": "✅ allowed: nothing at risk", "backup": "💾 would be backed up, then allowed",
               "ask": "❓ would ask you first", "block": "🛑 would be blocked"}[v.decision])
        if v.message:
            print(v.message)
        return 0

    if args.cmd == "prune":
        res = S.prune()
        print(f"Removed {res['snapshots_removed']} old snapshot(s) and {res['files_removed']} unused file copies. "
              f"Store now {guard._size(S.store_size())}.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
