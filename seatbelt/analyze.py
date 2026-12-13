"""
Work out what a command or file edit is about to destroy, BEFORE it runs.

analyze_command(cmd, cwd, shell)  -> [Action]
analyze_edit(tool_name, tool_input, cwd) -> [Action]

Action kinds
  delete        files/folders will be removed           (backed up first)
  modify        files will be overwritten/changed       (backed up first)
  unknown       something will be deleted, but we can't tell exactly what
                (find -delete, xargs rm, python -c "shutil.rmtree(...)"): back up the scope
  irreversible  changes outside this computer (cloud, database, git remote): can't be backed up
  security      not destructive but dangerous (secrets, download-and-run, sudo,
                persistence, turning off protections): asks the person, see security.py
  block         never allowed (wipe a disk, delete your home folder, tamper with Seatbelt)
"""
import glob
import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import config


@dataclass
class Action:
    kind: str
    paths: list = field(default_factory=list)
    desc: str = ""
    git_root: Path = None        # for git operations: precise file lists come from git itself


# ------------------------------------------------------------- tokenizing ---

HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def _strip_heredocs(cmd: str) -> str:
    """Remove heredoc bodies: their text is data, not commands."""
    lines, out, i = cmd.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = HEREDOC_RE.search(line)
        if m:
            delim = m.group(2)
            i += 1
            while i < len(lines) and lines[i].strip() != delim:
                i += 1
        i += 1
    return "\n".join(out)


def _scan(cmd: str):
    """Quote-aware pass: pull out $(...) and `...` (analyzed separately) and turn
    unquoted newlines into ';'. Returns (flattened_command, [substitutions])."""
    out, subs = [], []
    i, n = 0, len(cmd)
    sq = dq = False
    while i < n:
        c = cmd[i]
        if c == "\\" and not sq and i + 1 < n:
            out.append(cmd[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and (cmd.startswith("$(", i) or cmd.startswith("<(", i) or cmd.startswith(">(", i)):
            depth, j = 1, i + 2
            while j < n and depth:
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                j += 1
            subs.append(cmd[i + 2:j - 1])
            out.append(" SUBST ")
            i = j
            continue
        elif c == "`" and not sq:
            j = cmd.find("`", i + 1)
            j = n if j == -1 else j
            subs.append(cmd[i + 1:j])
            out.append(" SUBST ")
            i = j + 1
            continue
        elif c == "\n" and not sq and not dq:
            out.append(" ; ")
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out), subs


SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", "|&", ";;", "{", "}"}


def split_simple_commands(cmd: str):
    """Yield (words, redirect_targets) for every simple command, including those
    inside $(...), backticks, bash -c '...' and eval."""
    flat, subs = _scan(_strip_heredocs(cmd))
    for s in subs:
        yield from split_simple_commands(s)
    try:
        lex = shlex.shlex(flat, posix=True, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        lex.commenters = ""
        tokens = list(lex)
    except ValueError:                      # unbalanced quotes: fall back to a rough split
        tokens = flat.replace(";", " ; ").split()
    words, redirects, i = [], [], 0
    while i < len(tokens):
        t = tokens[i]
        if t in SEPARATORS:
            if words:
                yield words, redirects
            words, redirects = [], []
        elif t in (">", ">|", "&>", ">>", "&>>", "<", "<<", "<<<", ">&", "<&"):
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            if t in (">", ">|", "&>") and target and target not in SEPARATORS:
                if words and words[-1].isdigit():
                    words.pop()                 # "2>" : fd number, not an argument
                redirects.append(target)
            i += 1
        else:
            words.append(t)
        i += 1
    if words:
        yield words, redirects


WRAPPERS = {"sudo", "doas", "nohup", "time", "command", "builtin", "exec", "nice", "ionice",
            "stdbuf", "chronic", "timeout", "env", "caffeinate", "unbuffer"}
WRAPPER_ARG_FLAGS = {"-u", "-g", "-n", "-c", "-k", "-s", "--user", "--group", "-o", "-i", "-e"}


def strip_wrappers(words):
    words = list(words)
    while words:
        w = os.path.basename(words[0]).lower()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0]):
            words.pop(0)
        elif w in WRAPPERS:
            words.pop(0)
            while words and (words[0].startswith("-") or re.fullmatch(r"[A-Za-z_]\w*=.*", words[0])
                             or (w == "timeout" and re.fullmatch(r"\d+[smhd]?", words[0]))):
                flag = words.pop(0)
                if flag in WRAPPER_ARG_FLAGS and w in ("sudo", "doas", "nice", "ionice") and words:
                    words.pop(0)
        else:
            break
    return words


# ------------------------------------------------------------------ paths ---

def resolve(token: str, cwd: Path):
    """Expand ~, $VARS and globs; return existing paths (or the literal path)."""
    if token in ("SUBST", "") or token.startswith("$("):
        return []
    t = os.path.expandvars(os.path.expanduser(token))
    p = t if os.path.isabs(t) else str(cwd / t)
    if any(ch in t for ch in "*?["):
        return [Path(m) for m in sorted(glob.glob(p, recursive=True))]
    return [Path(p)]


def _norm(p: Path) -> Path:
    try:
        return Path(os.path.abspath(p))
    except (OSError, ValueError):
        return p


PERSONAL_FOLDERS = ["Desktop", "Documents", "Pictures", "Photos", "Music", "Videos", "Movies",
                    "Downloads", "OneDrive", "Library", "iCloud Drive", ".ssh", ".gnupg", ".claude"]


def protected_paths(include_personal=True):
    """Deleting these (or anything that contains them) is always blocked.
    include_personal=False: only the computer/home level (used for "delete whatever
    matches inside X" commands, where a personal folder is a legitimate scope)."""
    h = Path.home()
    items = [Path("/"), h, config.home()]
    for name in PERSONAL_FOLDERS if include_personal else [".ssh", ".gnupg", ".claude"]:
        items.append(h / name)
    for name in ["bin", "boot", "dev", "etc", "lib", "lib64", "opt", "proc", "sbin", "sys",
                 "usr", "var", "System", "Applications", "Library", "Users", "home", "private"]:
        items.append(Path("/") / name)
    if os.name == "nt":
        for d in "CDEFGH":
            items += [Path(f"{d}:\\"), Path(f"{d}:\\Windows"), Path(f"{d}:\\Program Files"),
                      Path(f"{d}:\\Program Files (x86)"), Path(f"{d}:\\Users")]
    return [_norm(p) for p in items]


def is_protected(target: Path, include_personal=True):
    """True if target IS a protected folder or CONTAINS one (rm -rf /home)."""
    t = _norm(target)
    for p in protected_paths(include_personal):
        if t == p or (t in p.parents):
            return p
    return None


def in_user_protected(target: Path, folders=None):
    """The folder the person protected in the app (Settings > Protected folders) that
    target is in, is, or contains. Everything inside such a folder is off limits."""
    if folders is None:
        folders = config.load().get("protected_folders") or []
    t = _norm(target)
    for f in folders:
        try:
            p = _norm(Path(os.path.expanduser(str(f))))
        except (TypeError, ValueError):
            continue
        if t == p or p in t.parents or t in p.parents:
            return p
    return None


SEATBELT_DIR_RE = re.compile(r"(?<![\w.-])\.seatbelt(?![\w.-])")


def touches_seatbelt(text: str) -> bool:
    """Does this mention Seatbelt's own folder (~/.seatbelt, $HOME/.seatbelt, its full path)?
    Only the folder itself counts, not other names that contain the word
    ('.zshrc.seatbelt-tmp' is an ordinary file)."""
    store = str(config.home())
    return bool(SEATBELT_DIR_RE.search(text)) or store in text


# ---------------------------------------------------------- command rules ---

DELETE_CMDS = {"rm", "unlink", "rmdir", "shred", "srm", "del", "erase", "rd",
               "remove-item", "ri"}
MOVE_CMDS = {"mv", "move", "move-item", "mi"}
COPY_CMDS = {"cp", "copy", "copy-item", "cpi", "ditto"}
OVERWRITE_CMDS = {"truncate", "set-content", "sc", "out-file", "clear-content", "clc"}
INPLACE_CMDS = {"sed", "gsed", "perl"}
PERM_CMDS = {"chmod", "chown", "chgrp"}
DISK_CMDS = {"mkfs", "fdisk", "sfdisk", "parted", "wipefs", "diskpart", "format-volume",
             "clear-disk", "diskutil"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd"}
INTERPRETERS = {"python", "python3", "py", "node", "deno", "bun", "ruby", "php"}
INLINE_DELETE_RE = re.compile(
    r"rmtree|os\.remove|os\.unlink|\.unlink\(|os\.rmdir|send2trash|rmSync|rmdirSync|unlinkSync|"
    r"fs\.rm\(|fs\.rmdir|fs\.unlink|FileUtils\.rm|File\.delete|Dir\.delete|unlink\(|rm_rf|"
    r"Remove-Item", re.I)
DESTRUCTIVE_SQL_RE = re.compile(
    r"\bdrop\s+(database|table|schema|collection|index|view)\b|\btruncate\b|"
    r"\bdelete\s+from\s+\w+(?!.*\bwhere\b)|\balter\s+table\b.*\bdrop\b|flushall|flushdb|"
    r"dropDatabase|\.drop\(|deleteMany\(\s*\{\s*\}\s*\)", re.I | re.S)
DB_CLIENTS = {"psql", "mysql", "mariadb", "sqlcmd", "mongosh", "mongo", "redis-cli",
              "cockroach", "clickhouse-client", "duckdb", "pgcli", "mycli", "litecli", "sqlite3"}
DB_TOOLS = {"dropdb": "deletes a whole database", "dropuser": "deletes a database user"}


def _args(words, value_flags=()):
    """Non-option arguments (respects "--")."""
    out, i, end = [], 1, False
    while i < len(words):
        w = words[i]
        if end:
            out.append(w)
        elif w == "--":
            end = True
        elif w.startswith("-") and len(w) > 1:
            if w in value_flags and i + 1 < len(words):
                i += 1
        else:
            out.append(w)
        i += 1
    return out


def _ps_args(words):
    """PowerShell: positional args plus -Path/-LiteralPath/-Destination values; a,b lists."""
    out, i = [], 1
    while i < len(words):
        w = words[i]
        if w.lower() in ("-path", "-literalpath", "-destination", "-filepath") and i + 1 < len(words):
            out += words[i + 1].split(",")
            i += 2
            continue
        if not w.startswith("-"):
            out += [x for x in w.split(",") if x]
        i += 1
    return out


def _cmd_args(words):
    """cmd.exe style (del /s /q path): /x switches are options."""
    return [w for w in words[1:] if not re.fullmatch(r"/[A-Za-z?](:\S*)?", w)]


def _git(words, cwd):
    sub = next((w for w in words[1:] if not w.startswith("-")), "")
    rest = words[words.index(sub) + 1:] if sub in words else []
    flags = set(rest)
    root = _git_root(cwd)

    if sub == "push" and (flags & {"--force", "-f", "--force-with-lease", "--mirror", "--delete", "-d"}
                          or any(w.startswith(":") or w.startswith("+") for w in rest)
                          or any(w.startswith("--force") for w in rest)):
        return [Action("irreversible", desc="force-pushes or deletes on the git remote, "
                                            "which can overwrite other people's history")]
    if root is None:
        return []
    if sub == "reset" and "--hard" in flags:
        return [Action("modify", desc="git reset --hard discards uncommitted changes", git_root=root)]
    if sub == "checkout" and ("--" in rest or "." in rest or "-f" in flags or "--force" in flags):
        return [Action("modify", desc="git checkout overwrites uncommitted changes", git_root=root)]
    if sub == "restore" and not (flags <= {"--staged", "-S"} and flags):
        return [Action("modify", desc="git restore discards uncommitted changes", git_root=root)]
    if sub == "switch" and flags & {"--discard-changes", "-f", "--force"}:
        return [Action("modify", desc="git switch discards uncommitted changes", git_root=root)]
    if sub == "clean" and any(w.startswith("-") and "f" in w.lstrip("-") for w in rest if not w.startswith("--"))\
            or (sub == "clean" and "--force" in flags):
        return [Action("delete", desc="git clean deletes untracked files", git_root=root,
                       paths=_git_clean_preview(root, rest, cwd))]
    if sub == "stash" and rest[:1] and rest[0] in ("drop", "clear"):
        return [Action("modify", desc="git stash drop/clear throws away stashed work", git_root=root,
                       paths=[root / ".git"])]
    if sub in ("filter-branch", "filter-repo") or (sub == "reflog" and "expire" in rest) or \
            (sub == "gc" and any(w.startswith("--prune") for w in rest)):
        return [Action("modify", desc=f"git {sub} rewrites or prunes history", paths=[root / ".git"])]
    if sub == "rm":
        return [Action("delete", desc="git rm deletes files",
                       paths=[p for a in _args(words[1:]) for p in resolve(a, cwd)])]
    return []


def _git_root(cwd):
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=cwd, capture_output=True,
                             text=True, timeout=10)
        return Path(out.stdout.strip()) if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _git_clean_preview(root, rest, cwd):
    """Ask git exactly which files clean would delete (same flags, dry run)."""
    flags = [w.replace("f", "") if (w.startswith("-") and not w.startswith("--")) else w
             for w in rest if w.startswith("-") and w != "--force"]
    flags = [f for f in flags if f not in ("-", "")]
    paths = [w for w in rest if not w.startswith("-")]
    try:
        out = subprocess.run(["git", "clean", "-n", *flags, "--", *paths], cwd=cwd,
                             capture_output=True, text=True, timeout=20)
        return [Path(cwd) / line[len("Would remove "):].strip()
                for line in out.stdout.splitlines() if line.startswith("Would remove ")]
    except (OSError, subprocess.SubprocessError):
        return [root]


def git_dirty_files(root: Path):
    """Files that git reset/checkout/restore would overwrite or remove."""
    try:
        out = subprocess.run(["git", "status", "--porcelain", "-z", "--untracked-files=no"],
                             cwd=root, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return [root]
    files, parts = [], out.stdout.split("\0")
    i = 0
    while i < len(parts):
        entry = parts[i]
        if len(entry) > 3:
            files.append(root / entry[3:])
            if entry[0] in "RC":            # renames carry the old path as the next field
                i += 1
        i += 1
    return files


def analyze_simple(words, redirects, cwd: Path, depth=0):
    actions = []
    for r in redirects:
        if r.startswith("/dev/") or r in ("NUL", "nul", "$null", "SUBST"):
            continue
        for p in resolve(r, cwd):
            if p.exists():
                actions.append(Action("modify", [p], f"overwrites {p.name}"))
    words = strip_wrappers(words)
    if not words:
        return actions
    raw = words[0]
    name = os.path.basename(raw).lower()
    if name.endswith(".exe"):
        name = name[:-4]
    whole = " ".join(words)

    # Seatbelt's own command line (seatbelt ..., python -m seatbelt ...): reading and
    # restoring are fine; switching it off or deleting backups needs the person.
    if name == "seatbelt" or (name in INTERPRETERS and words[1:3] == ["-m", "seatbelt"]):
        rest = words[1:] if name == "seatbelt" else words[3:]
        sub = next((w for w in rest if not w.startswith("-")), "")
        if sub in ("uninstall", "prune", "install") or (sub == "watch" and "--uninstall" in rest):
            return actions + [Action("irreversible", desc=f"changes Seatbelt itself (seatbelt {sub})")]
        return actions
    # Unlocking a folder the person protected (chflags nouchg / xattr / SetFile on a Mac,
    # icacls / takeown / Set-Acl on Windows) is never for an agent.
    if name in ("chflags", "setfile", "xattr", "attrib", "icacls", "cacls", "takeown", "set-acl"):
        for w in words[1:]:
            if w.startswith("-") or w in ("nouchg", "uchg", "noschg"):
                continue
            mine = in_user_protected(Path(os.path.expanduser(w)) if os.path.isabs(os.path.expanduser(w))
                                     else Path(cwd) / w)
            if mine:
                return actions + [Action("block", desc=f"would unlock or change the lock on {mine}, which you protected")]
    if "Seatbelt Lockbox" in whole or "lockbox.sparsebundle" in whole:
        return actions + [Action("block", desc="tries to open your Lockbox, which is private")]
    if touches_seatbelt(whole):
        if name in DELETE_CMDS | MOVE_CMDS | OVERWRITE_CMDS | PERM_CMDS | INPLACE_CMDS \
                or name in SHELLS or name in INTERPRETERS or redirects:
            return [Action("block", desc="tries to change Seatbelt's own backups")]

    # Nested shells: bash -c '...', eval '...'
    if depth < 4 and ((name in SHELLS and ("-c" in words or "/c" in words or "-Command" in words
                                            or "-command" in words)) or name == "eval"):
        flag_i = next((i for i, w in enumerate(words) if w in ("-c", "/c", "-Command", "-command")), 0)
        inner = " ".join(words[flag_i + 1:]) if name != "eval" else " ".join(words[1:])
        return actions + analyze_command(inner, cwd, depth=depth + 1)

    if name in DISK_CMDS or name.startswith("mkfs") or (name == "format" and any(
            re.fullmatch(r"[A-Za-z]:", w) for w in words[1:])):
        return [Action("block", desc=f"{name} can wipe a whole disk")]
    if name == "dd":
        of = next((w[3:] for w in words if w.startswith("of=")), None)
        if of and of.startswith("/dev/") and of not in ("/dev/null",):
            return [Action("block", desc="dd writing to a disk device can wipe it")]
        if of:
            actions.append(Action("modify", resolve(of, cwd), f"dd overwrites {of}"))
        return actions

    if name in DELETE_CMDS:
        if name in ("remove-item", "ri") or (name in ("rm", "del", "rd", "rmdir", "erase")
                                             and any(w.lower() in ("-recurse", "-force", "-path")
                                                     for w in words)):
            args = _ps_args(words)
        elif name in ("del", "erase", "rd"):
            args = _cmd_args(words)
        else:
            args = _args(words)
        paths = [p for a in args for p in resolve(a, cwd)]
        actions.append(Action("delete", paths, f"{name} deletes files"))
        return actions

    if name in MOVE_CMDS:
        args = _ps_args(words) if name in ("move-item", "mi") else _args(words, {"-t", "-S"})
        paths = [p for a in args for p in resolve(a, cwd)]
        if paths:
            # Sources disappear from where they were; destination may be overwritten.
            actions.append(Action("modify", paths, f"{name} moves files (and may overwrite the destination)"))
        return actions

    if name in COPY_CMDS:
        args = _ps_args(words) if name in ("copy-item", "cpi") else _args(words, {"-t", "-S"})
        if len(args) >= 2:
            dest = resolve(args[-1], cwd)
            existing = [d for d in dest if d.exists()]
            if existing:
                actions.append(Action("modify", existing, f"{name} may overwrite files in {args[-1]}"))
        return actions

    if name == "rsync" and any(w.startswith("--delete") for w in words):
        args = _args(words, {"-e", "--exclude", "--include", "--filter"})
        if args and ":" not in args[-1]:
            actions.append(Action("delete", resolve(args[-1], cwd), "rsync --delete removes files in the destination"))
        elif args:
            actions.append(Action("irreversible", desc="rsync --delete removes files on another machine"))
        return actions

    if name in OVERWRITE_CMDS or (name == "tee" and not {"-a", "--append"} & set(words)) \
            or (name in ("new-item", "ni") and any(w.lower() == "-force" for w in words)):
        if name in ("set-content", "sc", "out-file", "clear-content", "clc", "new-item", "ni"):
            args = _ps_args(words)[:1]
        else:
            args = _args(words, {"-s", "--size", "-r", "--reference"})
        paths = [p for a in args for p in resolve(a, cwd) if p.exists()]
        if paths:
            actions.append(Action("modify", paths, f"{name} overwrites files"))
        return actions

    if name in INPLACE_CMDS and any(w == "-i" or w.startswith("-i") or w == "--in-place"
                                    or (w.startswith("-") and "i" in w and name == "perl") for w in words):
        if name == "perl" and any(w in ("-e", "-E") or "e" in w.lstrip("-") for w in words if w.startswith("-")) \
                and not any("i" in w.lstrip("-") for w in words if w.startswith("-")):
            return actions
        args = _args(words, {"-e", "--expression", "-f", "--file", "-E"})
        paths = [p for a in args for p in resolve(a, cwd) if p.is_file()]
        if paths:
            actions.append(Action("modify", paths, f"{name} edits files in place"))
        return actions

    if name in PERM_CMDS and any(w in ("-R", "--recursive") or (w.startswith("-") and "R" in w) for w in words):
        args = _args(words)[1:]                       # first arg is the mode/owner
        paths = [p for a in args for p in resolve(a, cwd)]
        actions.append(Action("modify", paths, f"{name} -R changes permissions on everything inside"))
        return actions

    if name == "find" and ("-delete" in words or any(w in ("-exec", "-execdir", "-ok") for w in words)):
        execs = " ".join(words)
        if "-delete" in words or re.search(r"-exec(dir)?\s+(rm|unlink|shred|mv)\b", execs):
            roots = []
            for w in words[1:]:
                if w.startswith("-") or w in ("(", "!"):
                    break
                roots += resolve(w, cwd)
            actions.append(Action("unknown", roots or [cwd], "find deletes every file that matches"))
        return actions

    if name == "xargs":
        inner = strip_wrappers([w for w in words[1:] if not w.startswith("-")])
        if inner and os.path.basename(inner[0]).lower() in DELETE_CMDS | MOVE_CMDS:
            actions.append(Action("unknown", [cwd], f"xargs {inner[0]} deletes a list of files "
                                                    f"Seatbelt can't see in advance"))
        return actions

    if name in INTERPRETERS or name == "perl":
        code_flag = next((i for i, w in enumerate(words) if w in ("-c", "-e", "-E", "--eval", "-r", "-p")), None)
        if code_flag is not None and INLINE_DELETE_RE.search(" ".join(words[code_flag + 1:])):
            actions.append(Action("unknown", [cwd], f"inline {name} code deletes files"))
        return actions

    if name == "git":
        return actions + _git(words, cwd)

    if name == "sqlite3":
        args = _args(words, {"-cmd", "-separator", "-newline"})
        if args and DESTRUCTIVE_SQL_RE.search(whole):
            db = [p for p in resolve(args[0], cwd) if p.exists()]
            if db:
                actions.append(Action("modify", db, "runs destructive SQL on a local database file"))
        return actions
    if name in DB_CLIENTS and DESTRUCTIVE_SQL_RE.search(whole):
        return actions + [Action("irreversible", desc=f"runs destructive database commands ({name}): "
                                                      "DROP / TRUNCATE / DELETE without WHERE")]
    if name in DB_TOOLS:
        return actions + [Action("irreversible", desc=f"{name} {DB_TOOLS[name]}")]

    irreversible = _irreversible(name, words)
    if irreversible:
        actions.append(Action("irreversible", desc=irreversible))
    return actions


def _irreversible(name, words):
    low = [w.lower() for w in words]
    s = " ".join(low)
    sub = low[1] if len(low) > 1 else ""
    rules = [
        (name in ("terraform", "tofu") and sub == "destroy", "destroys real cloud infrastructure (terraform destroy)"),
        (name in ("terraform", "tofu") and sub == "apply" and ("-destroy" in low or "-auto-approve" in low),
         "applies infrastructure changes without review (terraform apply -auto-approve)"),
        (name == "pulumi" and sub in ("destroy", "down"), "destroys cloud infrastructure (pulumi destroy)"),
        (name == "cdk" and sub == "destroy", "destroys a CloudFormation stack (cdk destroy)"),
        (name in ("kubectl", "oc") and sub in ("delete", "drain"), f"{sub}s Kubernetes resources"),
        (name == "helm" and sub in ("uninstall", "delete"), "uninstalls a Helm release"),
        (name == "aws" and (re.search(r"\b(delete|terminate|remove|deregister|purge)-", s)
                            or re.search(r"\bs3 (rm|rb)\b", s) or ("s3 sync" in s and "--delete" in s)),
         "deletes resources in your AWS account"),
        (name == "gcloud" and re.search(r"\b(delete|remove|reset)\b", s), "deletes resources in Google Cloud"),
        (name == "gsutil" and re.search(r"\b(rm|rb)\b", s), "deletes Google Cloud Storage data"),
        (name == "az" and re.search(r"\b(delete|purge|remove)\b", s), "deletes resources in Azure"),
        (name == "doctl" and re.search(r"\b(delete|rm)\b", s), "deletes DigitalOcean resources"),
        (name in ("fly", "flyctl") and re.search(r"\b(destroy|delete|remove)\b", s), "destroys Fly.io apps or volumes"),
        (name == "railway" and re.search(r"\b(down|delete|remove)\b", s), "deletes Railway services or data"),
        (name == "vercel" and sub in ("rm", "remove"), "removes Vercel deployments"),
        (name == "netlify" and "delete" in s, "deletes a Netlify site"),
        (name == "heroku" and re.search(r"destroy|pg:reset|pg:drop|addons:destroy", s), "destroys Heroku apps or databases"),
        (name == "supabase" and "reset" in s, "resets a Supabase database"),
        (name == "firebase" and ":delete" in s, "deletes Firebase data or resources"),
        (name == "gh" and re.search(r"\b(repo|release) delete\b", s), "deletes a GitHub repository or release"),
        (name == "npm" and sub in ("unpublish", "publish"), f"{sub}es a package on the public npm registry"),
        (name in ("twine",) and sub == "upload", "publishes a package to PyPI"),
        (name in ("docker", "podman") and (re.search(r"system prune|volume (rm|prune)", s)
                                           or (sub == "rm" and "-v" in low)), "deletes Docker volumes (their data is lost)"),
        (name in ("prisma",) and "migrate reset" in s, "wipes the database (prisma migrate reset)"),
        (name in ("rails", "rake", "bin/rails") and re.search(r"db:(drop|reset|purge)", s), "drops the Rails database"),
        ("manage.py" in s and "flush" in low, "deletes all data from the Django database"),
        (name in ("curl", "wget", "http", "https", "xh") and re.search(r"(-x|--request|--method)\s*delete|\bdelete\s+https?://", s),
         "sends a DELETE request to a remote server"),
    ]
    for cond, desc in rules:
        if cond:
            return desc
    return None


# ------------------------------------------------------------------ entry ---

def powershell_to_words(cmd: str):
    """PowerShell writes paths with backslashes (C:\\Windows) and escapes with a backtick, while
    the splitter below follows sh rules, where a backslash escapes. Make the command read the
    way PowerShell itself reads it: backslashes become path separators, backticks go."""
    return cmd.replace("`", "").replace("\\", "/")


def analyze_command(cmd: str, cwd, depth=0, powershell=False):
    if powershell:
        cmd = powershell_to_words(cmd)
    elif os.name == "nt" and depth == 0:
        # Git Bash on Windows: a backslash before a name is almost always a Windows path
        # (C:\\Users\\x), not an escape. Read it as a path, so nothing slips through.
        cmd = re.sub(r"\\(?=[\w.~-])", "/", cmd)
    cwd = Path(cwd)
    actions = []
    for words, redirects in split_simple_commands(cmd):
        bare = strip_wrappers(words)
        if bare and bare[0] in ("cd", "pushd", "Set-Location", "sl", "chdir") and len(bare) > 1:
            target = resolve(bare[1], cwd)            # follow "cd x && rm ..." correctly
            if target and target[0].is_dir():
                cwd = target[0]
            continue
        actions += analyze_simple(words, redirects, cwd, depth)
    if depth == 0 and config.load().get("security_checks", True):
        from . import security
        actions += security.analyze_command(cmd, cwd)
    return actions


EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}


def analyze_edit(tool_name, tool_input, cwd):
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path")
    if not path:
        return []
    p = Path(path) if os.path.isabs(path) else Path(cwd) / path
    if "Seatbelt Lockbox" in str(p):
        return [Action("block", desc="tries to change your Lockbox, which is private")]
    if touches_seatbelt(str(p)):
        return [Action("block", desc="tries to change Seatbelt's own backups")]
    actions = []
    if re.search(r"[/\\]\.claude[/\\]settings(\.local)?\.json$", str(p)):
        actions.append(Action("irreversible", desc="edits Claude Code settings, which could switch Seatbelt off"))
    if p.exists():
        actions.append(Action("modify", [p], f"{tool_name} changes {p.name}"))
    elif in_user_protected(p):
        actions.append(Action("block", desc=f"would add {p.name} to {in_user_protected(p)}, which you protected"))
    if config.load().get("security_checks", True):
        from . import security
        actions += security.analyze_edit(tool_name, tool_input, cwd)
    return actions
