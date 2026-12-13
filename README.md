# Seatbelt Guard

**A safety net for Claude Code.** Seatbelt Guard watches what Claude is about to do to your files. Before a risky command it quietly makes a backup. Before a big or irreversible one it asks you first. A few commands, like deleting your whole home folder, it never allows. And if something still goes wrong, you can put everything back.

It's the free Claude Code part of [Seatbelt](https://shopcheck.shop/seatbelt/), an undo button for everything on your Mac or PC.

## What it does

- **Backs up before risky commands.** Deleting, moving or overwriting files, `git reset --hard`, `git clean`, edits to files outside the project and similar. The backup happens in a moment and you won't notice it.
- **Asks before big or irreversible actions.** Mass deletes, force pushes, dropping databases, publishing packages and other things a backup can't undo. You see a plain-language explanation and decide.
- **Blocks disasters.** Things like `rm -rf ~`, wiping a disk or deleting the whole Desktop are refused, and Claude is told not to try to work around it.
- **Security checks.** It asks before Claude reads or sends secrets (SSH keys, `.env` files, browser passwords), pipes a download straight into a shell, uses `sudo`, adds programs that start automatically, turns off macOS or Windows protections, or writes API keys into code.
- **Undo anything.** Type `/seatbelt-guard:undo` and Claude lists your backups and puts files back. Seatbelt saves your current files first, so the undo can itself be undone. `/seatbelt-guard:log` shows what was backed up, asked about or blocked.
- **A baseline at the start of each session.** The project is backed up when a session starts, which also catches changes made by scripts the hooks can't see.

## Install

In Claude Code:

```
/plugin marketplace add grasu134-byte/seatbelt-guard
/plugin install seatbelt-guard@seatbelt-guard
```

Then start a new session. It needs Python 3, which comes with macOS (if it's missing, macOS offers to install it) and is a free download on Windows and Linux.

## What it runs, stores and sends

Being open about this matters for a safety tool:

- **Runs:** a Python script, `seatbelt/run_hook.py`, before each Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit and Read tool call, and when a session starts. It reads the command or the file path, never your conversation. On a Mac it shows a notification with the built-in `osascript` command when it blocks something.
- **Stores:** backups and a log in `~/.seatbelt` on your computer (`blobs/`, `store.db`, `log.jsonl`, `config.json`). Identical files are stored once, and old backups are pruned automatically. Claude is not allowed to touch this folder.
- **Sends:** nothing. Seatbelt Guard makes no network connections at all, has no account and no analytics, and installs no packages.

If you also install the full Seatbelt app, Seatbelt Guard steps aside so nothing runs twice. Both use the same backups.

## Settings

Edit `~/.seatbelt/config.json`. For example, `"security_checks": false` turns the security questions off, and `"notify": false` turns off notifications. Backups are kept for 30 days by default (`keep_days`).

## The full Seatbelt app

Seatbelt for Mac and Windows protects more than Claude Code: earlier versions of any folder you choose, a ransomware alarm, deleted-file recovery, a private vault and more. See [shopcheck.shop/seatbelt](https://shopcheck.shop/seatbelt/).

## Tests

`python3 -m unittest` runs 29 tests, including real disaster simulations (mass deletes, `git reset --hard`, `git clean`) that check every byte comes back.

## License

MIT
