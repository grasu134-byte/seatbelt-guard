"""
Security checks: things that destroy nothing but are dangerous anyway.

Each check returns Action("security", desc=...) so Seatbelt asks the person first,
explaining why. They look at the command's text and at file edits:

  secrets      reading passwords, keys and tokens (.env, ~/.ssh, cloud credentials,
               the macOS Keychain, browser logins), and above all sending them out
  download+run piping a script from the internet straight into a shell
  admin        sudo / su / doas
  persistence  making something start automatically (LaunchAgents, cron, login items,
               shell startup files) or changing who can log in (authorized_keys)
  protections  switching off macOS security (Gatekeeper, SIP, firewall, quarantine),
               chmod 777, trusting a new root certificate
  keys in code writing what looks like a real API key into a source file

Switch them all off with {"security_checks": false} in ~/.seatbelt/config.json.
"""
import os
import re
from pathlib import Path

from .analyze import Action, split_simple_commands, strip_wrappers


def _slashes(p):
    """Windows paths use backslashes; the checks below are written with forward slashes."""
    return p.replace("\\", "/") if os.name == "nt" else p


def _sec(desc):
    return Action("security", desc=desc)


# ------------------------------------------------------------- secrets ---

HOME = r"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+|/home/[^/\s'\"]+|/root)"
SECRET_PATHS = [
    (re.compile(HOME + r"/\.ssh/(?!known_hosts\b|config\b|[^\s'\"]*\.pub\b)[^\s'\";|&]*"), "your SSH keys"),
    (re.compile(HOME + r"/\.ssh/?(?=[\s'\";|&]|$)"), "your SSH keys"),
    (re.compile(HOME + r"/\.aws(?:/|\b)"), "your AWS credentials"),
    (re.compile(HOME + r"/\.config/gcloud\b"), "your Google Cloud credentials"),
    (re.compile(HOME + r"/\.azure\b"), "your Azure credentials"),
    (re.compile(HOME + r"/\.kube/config\b"), "your Kubernetes credentials"),
    (re.compile(HOME + r"/\.docker/config\.json\b"), "your Docker login"),
    (re.compile(HOME + r"/\.(?:npmrc|pypirc|netrc|git-credentials)\b"), "saved passwords or tokens"),
    (re.compile(HOME + r"/\.config/gh/hosts\.yml\b"), "your GitHub login"),
    (re.compile(HOME + r"/\.gnupg\b"), "your GPG keys"),
    (re.compile(HOME + r"/\.claude/\.credentials\.json\b"), "your Claude login"),
    (re.compile(HOME + r"/Library/Keychains\b"), "your Keychain"),
    (re.compile(r"Library/Application Support/(?:Google/Chrome|BraveSoftware|Microsoft Edge|Firefox|Arc)/"
                r"[^'\"]*(?:Login Data|Cookies|cookies\.sqlite|logins\.json|key4\.db)"), "your browser's saved logins"),
    (re.compile(r"Library/Cookies\b"), "your browser cookies"),
    (re.compile(r"(?:^|[\s'\"=/])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[\w-]+)?(?=[\s'\";|&)]|$)"),
     "a .env file (passwords and API keys)"),
    (re.compile(r"[\w./-]+\.(?:pem|p12|pfx|key|keystore|jks)(?=[\s'\";|&]|$)"), "a private key or certificate file"),
    (re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)"), "your SSH keys"),
]
KEYCHAIN_RE = re.compile(r"\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|export)\b")
SECRET_ENV_RE = re.compile(r"\$\{?\w*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY)\w*\}?", re.I)
# Commands that reveal a file's contents (or carry it somewhere) when given a secret file.
READERS = {"cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ag", "awk", "gawk", "sed",
           "strings", "base64", "xxd", "od", "hexdump", "source", ".", "open", "pbcopy", "bat", "nl", "cut",
           "sort", "uniq", "jq", "yq", "tar", "zip", "gzip", "7z", "cp", "ditto", "python", "python3", "node",
           "ruby", "perl", "php", "gpg", "security", "get-content", "gc", "type", "diff", "cmp",
           "vim", "vi", "nano", "emacs", "code", "column", "tr", "xargs", "dd", "mail", "sendmail"}

NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "scp", "sftp", "ftp", "rsync", "http", "https", "xh",
             "socat", "telnet", "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "aws", "gsutil"}
UPLOAD_RE = re.compile(r"(?:\s-d\s*@|\s--data(?:-binary|-raw|-urlencode)?[\s=]+@|\s-F\s*\S*=@|\s--form\s+\S*=@|"
                       r"\s-T\s|\s--upload-file\s|\s--post-file[\s=])")
HOST_RE = re.compile(r"(?:https?|ftp)://([^/\s'\":]+)|\b(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+):(?:/|\S)")
LOCAL_URL_RE = re.compile(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|\s|$)")


def _secrets_in(text):
    found = []
    for rx, what in SECRET_PATHS:
        if rx.search(text):
            found.append(what)
    if KEYCHAIN_RE.search(text):
        found.append("passwords from your Keychain")
    return list(dict.fromkeys(found))


# ----------------------------------------------------------- the rules ---

PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:sudo\s+)?"
    r"(?:ba|z|da|k|fi)?sh\b|\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|php|iex)\b",
    re.I)
SUBST_DOWNLOAD_RE = re.compile(r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b|"
                               r"\b(?:iex|invoke-expression)\b.*\b(?:iwr|irm|invoke-webrequest|downloadstring)\b", re.I)
PERSIST_PATH_RE = re.compile(r"Library/Launch(?:Agents|Daemons)\b|Start Menu/Programs/Startup\b|/etc/(?:cron|sudoers|hosts\b|pam\.d|ssh/sshd_config)|"
                             r"\.ssh/authorized_keys\b|/etc/profile\b|/etc/zshrc\b|/etc/paths\b")
STARTUP_FILES_RE = re.compile(r"(?:^|/)\.(?:zshrc|zprofile|zshenv|zlogin|bashrc|bash_profile|bash_login|profile|"
                              r"config/fish/config\.fish)$")
PROTECTIONS = [
    (re.compile(r"\bspctl\s+--(?:master-disable|global-disable|disable)\b"), "turns off Gatekeeper (the check on downloaded apps)"),
    (re.compile(r"\bcsrutil\s+disable\b"), "turns off System Integrity Protection"),
    (re.compile(r"socketfilterfw\s+--setglobalstate\s+off\b"), "turns off the firewall"),
    (re.compile(r"\bxattr\s+(?:-\w*\s+)*(?:-d\s+com\.apple\.quarantine|-c)\b"),
     "removes macOS's 'downloaded from the internet' safety check from a file"),
    (re.compile(r"\bsecurity\s+add-trusted-cert\b"), "makes your Mac trust a new certificate (lets traffic be intercepted)"),
    (re.compile(r"\bchmod\s+(?:-\w+\s+)*(?:0?777|a\+rwx|o\+w)\b"), "makes files writable by anyone on this Mac"),
    (re.compile(r"\bsystemsetup\s+-setremotelogin\s+on\b"), "turns on remote login (SSH) to this Mac"),
    (re.compile(r"\bdscl\s+\.\s+-(?:create|append|passwd)\b|\bsysadminctl\s+-addUser\b"), "creates or changes a user account"),
    (re.compile(r"\bgit\s+config\s+--global\s+credential\.helper\b"), "changes where Git keeps your passwords"),
    (re.compile(r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|>\s*~?/?\S*\.(?:zsh|bash)_history\b"), "erases your command history"),
]
KEY_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "an AWS access key"),
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}"), "an API secret key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}"), "a GitHub token"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "a Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "a Google API key"),
    (re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}"), "a Stripe live key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), "a private key"),
]
SECRET_FILE_OK_RE = re.compile(r"(?:^|/)\.env(?:\.[\w-]+)?$|\.(?:pem|key)$|/\.ssh/|/\.aws/|secrets?\.(?:json|ya?ml|toml)$")


def analyze_command(cmd: str, cwd):
    text = cmd
    actions = []
    simple = list(split_simple_commands(cmd))
    names = [(strip_wrappers(w) or [""])[0].lower() for w, _ in simple]
    raw_names = [(w[0].lower() if w else "") for w, _ in simple]

    # Download and run
    if PIPE_TO_SHELL_RE.search(text) or SUBST_DOWNLOAD_RE.search(text):
        actions.append(_sec("downloads a script from the internet and runs it straight away, unchecked"))

    # Secrets: read, and especially sent out
    network = any(n in NET_TOOLS for n in names)
    revealed = []
    for (words, redirects), name in zip(simple, names):
        if name not in READERS and name not in NET_TOOLS:
            continue
        bare = strip_wrappers(words)
        if name == "cp" and any(re.search(r"\.(?:example|sample|template|dist)\b", a) for a in bare[1:]):
            continue                                   # cp .env.example .env: setting up, not reading
        revealed += _secrets_in(" " + " ".join(bare[1:]) + " ")
    if KEYCHAIN_RE.search(text):
        revealed.append("passwords from your Keychain")
    revealed = list(dict.fromkeys(revealed))
    if network and (revealed or SECRET_ENV_RE.search(text)):
        what = ", ".join(revealed) or "secret tokens from your environment"
        m = HOST_RE.search(text)
        host = m and (m.group(1) or m.group(2))
        to = f" to {host}" if host else " over the internet"
        actions.append(_sec(f"reads {what} and sends data{to}. Only allow this if you trust where it's going"))
    elif revealed:
        actions.append(_sec(f"reads {', '.join(revealed)}"))
    elif network and UPLOAD_RE.search(" " + text) and not LOCAL_URL_RE.search(text):
        actions.append(_sec("uploads a file from this computer to the internet"))
    elif any(n in ("env", "printenv", "set", "export") and len(w) <= 2 for (w, _), n in zip(simple, raw_names)) and network:
        actions.append(_sec("sends your environment variables (which often hold tokens) over the internet"))

    # Committing secrets
    for (words, _), name in zip(simple, names):
        bare = strip_wrappers(words)
        if name == "git" and len(bare) > 2 and bare[1] == "add" and any(
                re.search(r"(?:^|/)\.env(?:\.(?!example|sample|template)[\w-]+)?$|\.(?:pem|key|p12)$|(?:^|/)id_(?:rsa|ed25519)$", a)
                for a in bare[2:]):
            actions.append(_sec("adds a secrets file to Git, where it can be pushed and leaked"))

    # Administrator rights
    if any(n in ("sudo", "doas", "su", "pkexec") for n in raw_names):
        actions.append(_sec("runs with administrator rights (sudo), with full access to your whole Mac"))

    # Persistence and who can log in
    if PERSIST_PATH_RE.search(text):
        what = "changes who can log in to this Mac over SSH" if "authorized_keys" in text else \
            "changes system files that run things automatically or control access"
        if "LaunchAgents" in text or "LaunchDaemons" in text:
            what = "adds or changes something that starts automatically when you log in"
        if not all(n in ("ls", "cat", "launchctl") and "load" not in text and "bootstrap" not in text
                   for n in names):
            actions.append(_sec(what))
    if any(n == "crontab" and not any(a in ("-l",) for a in w[1:]) for (w, _), n in zip(simple, names)):
        actions.append(_sec("changes scheduled tasks (cron) that run automatically"))
    if any(n == "launchctl" and any(a in ("load", "bootstrap", "enable", "submit") for a in w[1:])
           for (w, _), n in zip(simple, names)):
        actions.append(_sec("starts a background service that runs automatically"))
    # Windows: programs that start by themselves at sign-in or on a schedule
    if re.search(r"CurrentVersion/Run(?:Once)?\b", text, re.I) and re.search(
            r"\b(?:reg(?:\.exe)?\s+add|New-ItemProperty|Set-ItemProperty|sp|New-Item)\b", text, re.I):
        actions.append(_sec("adds something that starts automatically when you sign in to Windows"))
    if re.search(r"\bschtasks(?:\.exe)?\s+/create\b|\bRegister-ScheduledTask\b", text, re.I):
        actions.append(_sec("adds a scheduled task that runs automatically"))
    if re.search(r"Start Menu/Programs/Startup", text, re.I) and not all(n in ("ls", "dir", "cat", "get-childitem", "type") for n in names):
        actions.append(_sec("adds something that starts automatically when you sign in to Windows"))
    if re.search(r"\bSet-MpPreference\b.*-Disable|\bnetsh\s+advfirewall\s+set\s+\S+\s+state\s+off", text, re.I):
        actions.append(_sec("turns off Windows protections (Defender or the firewall)"))
    if re.search(r"\bosascript\b.*login item", text, re.I) or re.search(r"defaults\s+write\s+\S*loginitems", text, re.I):
        actions.append(_sec("adds a login item that starts automatically"))
    for m in re.finditer(r">>?\|?\s*['\"]?([^\s'\";|&]+)", text):
        if STARTUP_FILES_RE.search(m.group(1)):
            actions.append(_sec(f"changes {os.path.basename(m.group(1))}, which runs every time you open a terminal"))
    for words, redirects in simple:
        bare = strip_wrappers(words)
        if bare and bare[0] in ("tee",) and any(STARTUP_FILES_RE.search(a) for a in bare[1:]):
            actions.append(_sec("changes a shell startup file, which runs every time you open a terminal"))
        if bare and bare[0] in ("sed", "gsed", "perl") and any(a.startswith("-i") for a in bare[1:]) \
                and any(STARTUP_FILES_RE.search(a) for a in bare[1:]):
            actions.append(_sec("changes a shell startup file, which runs every time you open a terminal"))

    # macOS protections
    for rx, desc in PROTECTIONS:
        if rx.search(text):
            actions.append(_sec(desc))

    # Keys typed into the command itself
    if network:
        for rx, what in KEY_PATTERNS:
            if rx.search(text):
                actions.append(_sec(f"sends {what} that's written in the command"))
                break
    return _dedupe(actions)


def analyze_edit(tool_name, tool_input, cwd):
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or ""
    p = _slashes(str(Path(path) if os.path.isabs(path) else Path(cwd) / path))
    actions = []
    if PERSIST_PATH_RE.search(p):
        actions.append(_sec("changes who can log in to this Mac over SSH" if "authorized_keys" in p else
                            "adds or changes something that starts automatically or controls access"))
    if STARTUP_FILES_RE.search(p):
        actions.append(_sec(f"changes {os.path.basename(p)}, which runs every time you open a terminal"))
    content = " ".join(str(tool_input.get(k) or "") for k in ("content", "new_string", "new_source"))
    for e in tool_input.get("edits") or []:
        content += " " + str(e.get("new_string") or "")
    if content and not SECRET_FILE_OK_RE.search(p):
        for rx, what in KEY_PATTERNS:
            if rx.search(content):
                actions.append(_sec(f"writes what looks like {what} into {os.path.basename(p)}, where it could be "
                                    f"committed or shared. Keys belong in a .env file or a password manager"))
                break
    return _dedupe(actions)


def analyze_read(tool_input, cwd):
    """Claude Code's Read tool (and Grep on a single file)."""
    path = tool_input.get("file_path") or tool_input.get("path") or ""
    if not path:
        return []
    p = _slashes(os.path.abspath(os.path.join(cwd, os.path.expanduser(path))))
    shown = p.replace(_slashes(str(Path.home())), "~", 1)
    found = _secrets_in(" " + shown + " ") or _secrets_in(" " + p + " ")
    return [_sec(f"reads {', '.join(found)}")] if found else []


def _dedupe(actions):
    seen, out = set(), []
    for a in actions:
        if a.desc not in seen:
            seen.add(a.desc)
            out.append(a)
    return out
