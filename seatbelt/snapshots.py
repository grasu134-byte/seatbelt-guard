"""
Snapshot store: the "time machine".

Every file's contents are stored once, named by their SHA-256 hash, so taking the
same project again costs almost nothing. A snapshot is a list of paths -> content
hash (+ permissions, timestamps, symlinks, empty folders). It lives in
~/.seatbelt, outside every project, and the agent is blocked from touching it.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import time
from pathlib import Path

from . import config

CHUNK = 1 << 20


def _is_link(path, st):
    """Symlinks, and Windows junctions (not reported as symlinks, but followed by some
    delete tools: the cause of a 48,000-file agent incident)."""
    if stat.S_ISLNK(st.st_mode):
        return True
    isjunction = getattr(os.path, "isjunction", None)        # Python 3.12+
    if isjunction and isjunction(path):
        return True
    return bool(getattr(st, "st_reparse_tag", 0))           # older Pythons on Windows


class TooLarge(Exception):
    pass


class OutOfTime(Exception):
    pass


def _db():
    root = config.home()
    (root / "blobs").mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(root / "store.db", timeout=60)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
        CREATE TABLE IF NOT EXISTS snapshots(
            id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, label TEXT, reason TEXT,
            command TEXT, cwd TEXT, session TEXT, roots TEXT, file_count INT, bytes INT,
            skipped TEXT, complete INT DEFAULT 0);
        CREATE TABLE IF NOT EXISTS entries(
            snapshot_id INT, path TEXT, kind TEXT, hash TEXT, size INT, mode INT, mtime REAL, link TEXT);
        CREATE INDEX IF NOT EXISTS entries_snap ON entries(snapshot_id);
        CREATE TABLE IF NOT EXISTS hashcache(path TEXT PRIMARY KEY, size INT, mtime_ns INT, ino INT, hash TEXT);
    """)
    return con


def _blob_path(h):
    return config.home() / "blobs" / h[:2] / h[2:]


# ------------------------------------------------------------------ scan ---

def scan(paths, exclude_dirs=(), max_bytes=None):
    """Walk the given files/folders. Returns (items, file_count, total_bytes, skipped)
    where items are (path, kind, stat_result). Raises TooLarge past max_bytes."""
    items, total, files, skipped, seen = [], 0, 0, set(), set()
    exclude = set(exclude_dirs)

    def add(p, kind, st):
        nonlocal total, files
        key = os.path.normcase(os.path.abspath(p))
        if key in seen:
            return
        seen.add(key)
        items.append((Path(p), kind, st))
        if kind == "file":
            files += 1
            total += st.st_size
            if max_bytes is not None and total > max_bytes:
                raise TooLarge(total)

    for target in paths:
        target = Path(target)
        try:
            st = os.lstat(target)
        except OSError:
            continue
        if _is_link(target, st):
            add(target, "link", st)
        elif stat.S_ISREG(st.st_mode):
            add(target, "file", st)
        elif stat.S_ISDIR(st.st_mode):
            add(target, "dir", st)
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                keep = []
                for d in dirnames:
                    full = os.path.join(dirpath, d)
                    if d in exclude:
                        skipped.add(full)
                        continue
                    try:
                        dst = os.lstat(full)
                    except OSError:
                        continue
                    if _is_link(full, dst):
                        add(full, "link", dst)   # never follow links/junctions out of the tree
                    else:
                        add(full, "dir", dst)
                        keep.append(d)
                dirnames[:] = keep
                for f in filenames:
                    if f.startswith("Seatbelt tripwire"):
                        continue                  # ransomware decoys (watch.py) are never backed up
                    full = os.path.join(dirpath, f)
                    try:
                        fst = os.lstat(full)
                    except OSError:
                        continue
                    if _is_link(full, fst):
                        add(full, "link", fst)
                    elif stat.S_ISREG(fst.st_mode):
                        add(full, "file", fst)
    return items, files, total, sorted(skipped)


# ------------------------------------------------------------------ store ---

def _store_file(con, path: Path, st):
    """Hash + copy a file into the blob store (skips work if unchanged since last time)."""
    key = os.path.abspath(path)
    row = con.execute("SELECT size, mtime_ns, ino, hash FROM hashcache WHERE path=?", (key,)).fetchone()
    if row and row[0] == st.st_size and row[1] == st.st_mtime_ns and row[2] == st.st_ino \
            and _blob_path(row[3]).exists():
        return row[3]
    h = hashlib.sha256()
    blobs = config.home() / "blobs"
    fd, tmp = tempfile.mkstemp(dir=blobs, prefix=".incoming-")
    try:
        with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                h.update(chunk)
                out.write(chunk)
        digest = h.hexdigest()
        dest = _blob_path(digest)
        if dest.exists():
            os.remove(tmp)
        else:
            dest.parent.mkdir(exist_ok=True)
            os.replace(tmp, dest)
            try:
                os.chmod(dest, 0o444)     # read-only, a second line of defence
            except OSError:
                pass
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    con.execute("INSERT OR REPLACE INTO hashcache VALUES(?,?,?,?,?)",
                (key, st.st_size, st.st_mtime_ns, st.st_ino, digest))
    return digest


def take(paths, label="", reason="", command="", cwd="", session="", max_bytes=None,
         exclude_dirs=(), time_budget=None):
    """Back up files/folders. Returns dict(id, files, bytes, skipped)."""
    started = time.time()
    items, nfiles, total, skipped = scan(paths, exclude_dirs, max_bytes)
    con = _db()
    try:
        cur = con.execute(
            "INSERT INTO snapshots(created,label,reason,command,cwd,session,roots,file_count,bytes,skipped)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (time.time(), label, reason, command, str(cwd), session,
             json.dumps([os.path.abspath(p) for p in paths]), nfiles, total, json.dumps(skipped)))
        sid = cur.lastrowid
        rows = []
        for p, kind, st in items:
            if time_budget and time.time() - started > time_budget:
                raise OutOfTime()
            h = link = None
            if kind == "file":
                try:
                    h = _store_file(con, p, st)
                except OSError:
                    continue                    # unreadable file (locked, permission): skip it
            elif kind == "link":
                try:
                    link = os.readlink(p)
                except OSError:
                    continue
            rows.append((sid, os.path.abspath(p), kind, h, st.st_size, st.st_mode, st.st_mtime, link))
        con.executemany("INSERT INTO entries VALUES(?,?,?,?,?,?,?,?)", rows)
        con.execute("UPDATE snapshots SET complete=1 WHERE id=?", (sid,))
        con.commit()
        return {"id": sid, "files": nfiles, "bytes": total, "skipped": skipped}
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


# ------------------------------------------------------------- read/list ---

def list_snapshots(limit=30):
    con = _db()
    rows = con.execute("SELECT id, created, label, reason, command, file_count, bytes, roots FROM snapshots "
                       "WHERE complete=1 ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    out = []
    for r in rows:
        d = dict(zip(("id", "created", "label", "reason", "command", "files", "bytes"), r[:7]))
        try:
            d["roots"] = json.loads(r[7] or "[]")
        except ValueError:
            d["roots"] = []
        out.append(d)
    return out


def get(sid):
    con = _db()
    row = con.execute("SELECT id, created, label, reason, command, cwd, roots, file_count, bytes, skipped "
                      "FROM snapshots WHERE id=? AND complete=1", (sid,)).fetchone()
    if not row:
        con.close()
        return None
    meta = dict(zip(("id", "created", "label", "reason", "command", "cwd", "roots", "files", "bytes",
                     "skipped"), row))
    meta["roots"], meta["skipped"] = json.loads(meta["roots"]), json.loads(meta["skipped"])
    meta["entries"] = [dict(zip(("path", "kind", "hash", "size", "mode", "mtime", "link"), r)) for r in
                       con.execute("SELECT path, kind, hash, size, mode, mtime, link FROM entries "
                                   "WHERE snapshot_id=? ORDER BY path", (sid,))]
    con.close()
    return meta


def latest_id():
    con = _db()
    row = con.execute("SELECT MAX(id) FROM snapshots WHERE complete=1").fetchone()
    con.close()
    return row[0]


def _file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def compare(sid, subpath=None):
    """What changed since the snapshot: {'missing': [...], 'changed': [...], 'same': n}"""
    snap = get(sid)
    out = {"missing": [], "changed": [], "same": 0}
    for e in _select(snap, subpath):
        p = Path(e["path"])
        if not os.path.lexists(p):
            out["missing"].append(e["path"])
        elif e["kind"] == "file":
            try:
                if p.is_symlink() or not p.is_file() or os.path.getsize(p) != e["size"] or _file_hash(p) != e["hash"]:
                    out["changed"].append(e["path"])
                else:
                    out["same"] += 1
            except OSError:
                out["changed"].append(e["path"])
        else:
            out["same"] += 1
    return out


def _select(snap, subpath):
    if not subpath:
        return snap["entries"]
    sub = os.path.abspath(subpath)
    return [e for e in snap["entries"] if e["path"] == sub or e["path"].startswith(sub.rstrip(os.sep) + os.sep)]


# --------------------------------------------------------------- restore ---

def restore(sid, subpath=None, exact=False, dry_run=False):
    """Put files back exactly as they were in snapshot `sid`.
    exact=True also removes files created since then inside the snapshot's folders.
    A safety snapshot of the current state is taken first, so a restore can be undone too."""
    snap = get(sid)
    if snap is None:
        raise ValueError(f"No snapshot #{sid}")
    entries = _select(snap, subpath)
    diff = compare(sid, subpath)
    to_write = set(diff["missing"]) | set(diff["changed"])
    extras = []
    if exact:
        known = {e["path"] for e in snap["entries"]}
        roots = [r for r in snap["roots"] if os.path.isdir(r)]
        if subpath:
            roots = [os.path.abspath(subpath)] if os.path.isdir(subpath) else []
        skipped = set(snap["skipped"])
        for root in roots:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) not in skipped]
                for f in filenames:
                    full = os.path.join(dirpath, f)
                    if full not in known:
                        extras.append(full)
    kinds = {e["path"]: e["kind"] for e in entries}
    if dry_run:
        return {"restore": sorted(to_write), "remove": sorted(extras), "safety_id": None,
                "files": sum(kinds.get(p) != "dir" for p in to_write),
                "folders": sum(kinds.get(p) == "dir" for p in to_write)}

    safety = None
    current = [p for p in to_write if os.path.lexists(p)] + extras
    if current:
        safety = take(current, label=f"before restoring #{sid}", reason="automatic safety copy")["id"]

    for e in sorted(entries, key=lambda e: (e["kind"] != "dir", e["path"])):
        p = Path(e["path"])
        if e["kind"] == "dir":
            p.mkdir(parents=True, exist_ok=True)
    restored = folders = 0
    for e in entries:
        if e["path"] not in to_write:
            continue
        p = Path(e["path"])
        p.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(p) and (p.is_dir() and not p.is_symlink()) and e["kind"] != "dir":
            shutil.rmtree(p)
        elif os.path.lexists(p) and e["kind"] != "dir":
            os.remove(p)
        if e["kind"] == "file":
            fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".seatbelt-restore-")
            with os.fdopen(fd, "wb") as out, open(_blob_path(e["hash"]), "rb") as src:
                shutil.copyfileobj(src, out, CHUNK)
            os.replace(tmp, p)
            try:
                os.chmod(p, stat.S_IMODE(e["mode"]))
                os.utime(p, (e["mtime"], e["mtime"]))
            except OSError:
                pass
            restored += 1
        elif e["kind"] == "link":
            os.symlink(e["link"], p)
            restored += 1
        elif e["kind"] == "dir":
            p.mkdir(parents=True, exist_ok=True)
            folders += 1
    for e in entries:                        # folder permissions last (a read-only folder blocks writes)
        if e["kind"] == "dir" and os.path.isdir(e["path"]):
            try:
                os.chmod(e["path"], stat.S_IMODE(e["mode"]))
            except OSError:
                pass
    for x in extras:
        try:
            os.remove(x)
        except OSError:
            pass
    return {"restored": restored, "folders": folders, "unchanged": len(entries) - restored - folders,
            "removed": len(extras), "safety_id": safety}


# ----------------------------------------------------------------- prune ---

def store_size():
    total = 0
    for dirpath, _, files in os.walk(config.home() / "blobs"):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(dirpath, f))
            except OSError:
                pass
    return total


def prune(cfg=None, keep=None, days=None, max_gb=None):
    """Delete old snapshots (keeps the newest 5 no matter what) and unused file copies."""
    cfg = cfg or config.load()
    if cfg.get("cleanup_frozen"):
        # Frozen after a ransomware alarm: never delete a version that may be the last good one.
        return {"snapshots_removed": 0, "files_removed": 0, "frozen": True}
    keep = keep if keep is not None else cfg["keep_snapshots"]
    days = days if days is not None else cfg["keep_days"]
    max_bytes = (max_gb if max_gb is not None else cfg["max_store_gb"]) * 1024 ** 3
    con = _db()
    ids = [r[0] for r in con.execute("SELECT id FROM snapshots ORDER BY id DESC")]
    # Folder versions (label "watch") are thinned by watch.py, so they don't count towards "keep".
    counted = [r[0] for r in con.execute("SELECT id FROM snapshots WHERE label != 'watch' ORDER BY id DESC")]
    cutoff = time.time() - days * 86400
    old = set(counted[max(keep, 5):])
    old |= {r[0] for r in con.execute("SELECT id FROM snapshots WHERE created < ?", (cutoff,))
            if r[0] not in ids[:5]}
    old |= {r[0] for r in con.execute("SELECT id FROM snapshots WHERE complete=0")}
    # The newest version of each watched folder is what deleted files come back from: keep it.
    newest_watch = {r[0] for r in con.execute(
        "SELECT MAX(id) FROM snapshots WHERE label='watch' AND complete=1 GROUP BY roots")}
    old -= newest_watch
    for sid in old:
        con.execute("DELETE FROM entries WHERE snapshot_id=?", (sid,))
        con.execute("DELETE FROM snapshots WHERE id=?", (sid,))
    con.commit()
    removed_blobs = _gc(con)
    # Still too big? Drop the oldest until under the limit (keep newest 5).
    while store_size() > max_bytes:
        row = con.execute("SELECT id FROM snapshots WHERE id NOT IN (%s) ORDER BY id ASC LIMIT 1"
                          % ",".join(str(i) for i in newest_watch or {-1})).fetchone()
        if not row or row[0] in ids[:5]:
            break
        con.execute("DELETE FROM entries WHERE snapshot_id=?", (row[0],))
        con.execute("DELETE FROM snapshots WHERE id=?", (row[0],))
        con.commit()
        old.add(row[0])
        removed_blobs += _gc(con)
    con.close()
    return {"snapshots_removed": len(old), "files_removed": removed_blobs}


def forget(path):
    """Remove every saved copy of a file (or everything inside a folder) from all backups.
    Used by the Shredder and the Lockbox: private files shouldn't live on in Seatbelt's store."""
    path = os.path.abspath(path)
    like = path.rstrip(os.sep) + os.sep + "%"
    con = _db()
    try:
        n = con.execute("SELECT COUNT(*) FROM entries WHERE path=? OR path LIKE ?", (path, like)).fetchone()[0]
        con.execute("DELETE FROM entries WHERE path=? OR path LIKE ?", (path, like))
        con.execute("DELETE FROM hashcache WHERE path=? OR path LIKE ?", (path, like))
        con.commit()
        _gc(con)
        return n
    finally:
        con.close()


def file_versions(path):
    """Every saved version of one file, newest first: distinct contents only."""
    path = os.path.abspath(path)
    con = _db()
    rows = con.execute("SELECT s.id, s.created, s.label, e.hash, e.size FROM entries e JOIN snapshots s "
                       "ON s.id = e.snapshot_id WHERE e.path=? AND e.kind='file' AND s.complete=1 "
                       "ORDER BY s.id DESC", (path,)).fetchall()
    con.close()
    out, seen = [], set()
    for sid, created, label, h, size in rows:
        if h in seen:
            continue
        seen.add(h)
        out.append({"id": sid, "created": created, "label": label, "hash": h, "size": size})
    return out


def find_files(query, limit=200):
    """Files Seatbelt has a copy of whose name contains query (also ones deleted since)."""
    q = "%" + query.replace("%", "").replace("_", "") + "%"
    con = _db()
    rows = con.execute("SELECT path, MAX(snapshot_id), MAX(size) FROM entries WHERE kind='file' AND path LIKE ? "
                       "GROUP BY path ORDER BY MAX(snapshot_id) DESC LIMIT ?", (q, limit * 3)).fetchall()
    con.close()
    out = []
    for path, sid, size in rows:
        if query.lower() in os.path.basename(path).lower():
            out.append({"path": path, "exists": os.path.exists(path), "size": size, "last_snapshot": sid})
        if len(out) >= limit:
            break
    return out


def blob_path(h):
    return _blob_path(h)


def delete(ids):
    """Remove these snapshots (and file copies nothing else uses)."""
    ids = list(ids)
    if not ids:
        return 0
    con = _db()
    try:
        for sid in ids:
            con.execute("DELETE FROM entries WHERE snapshot_id=?", (sid,))
            con.execute("DELETE FROM snapshots WHERE id=?", (sid,))
        con.commit()
        return _gc(con)
    finally:
        con.close()


def _gc(con):
    used = {r[0] for r in con.execute("SELECT DISTINCT hash FROM entries WHERE hash IS NOT NULL")}
    removed = 0
    for dirpath, _, files in os.walk(config.home() / "blobs"):
        for f in files:
            h = os.path.basename(dirpath) + f
            if f.startswith(".incoming-") or h not in used:
                full = os.path.join(dirpath, f)
                try:
                    os.chmod(full, 0o644)
                    os.remove(full)
                    removed += 1
                except OSError:
                    pass
    con.execute("DELETE FROM hashcache WHERE hash NOT IN (SELECT DISTINCT hash FROM entries WHERE hash IS NOT NULL)")
    con.commit()
    return removed
