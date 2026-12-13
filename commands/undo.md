---
description: Put files back from a Seatbelt Guard backup (list backups, restore one, or undo the last risky action)
argument-hint: "[backup number]"
---

The user wants to undo damage using Seatbelt Guard's backups. Seatbelt Guard keeps them in `~/.seatbelt` on this computer.

1. Run `python3 "${CLAUDE_PLUGIN_ROOT}/seatbelt/undo.py" list` and show the user the recent backups in plain words (number, time, and the command each one was taken before).
2. If the user gave a backup number ($ARGUMENTS), use it. Otherwise ask which backup they want, suggesting the newest one taken before the command that caused the damage.
3. Run `python3 "${CLAUDE_PLUGIN_ROOT}/seatbelt/undo.py" restore <number> --dry-run` and tell the user what will come back.
4. Only after the user agrees, run `python3 "${CLAUDE_PLUGIN_ROOT}/seatbelt/undo.py" restore <number> -y`. Seatbelt saves the current files as a new backup first, so this can be undone too.
5. Tell the user what was restored.
