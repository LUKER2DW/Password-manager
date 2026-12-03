Vault, portable copy
====================

This folder is a portable copy of Vault, the password manager. Run vault-desktop.exe.
vault.exe is the command-line client (`vault --help`).
vault-mcp.exe is the MCP server AI agents use (docs/CLI.md); delete it if you don't want it.
The app answers it only here, next to vault-desktop.exe.

What "portable" means
---------------------
The empty file named "portable" next to the programs makes them keep everything they write
in the "data" folder here (made at the first start): settings, caches, the security log,
the browser extension's folder. Nothing is written elsewhere on the computer, except what
you turn on yourself (below). Your vault file goes wherever you save it; keeping it in this
folder is fine.

Your Secret Key is NOT kept here. It stays in each computer's own credential store (under its
security chip where it has one). On a new computer, type your Secret Key or scan the QR code
of your emergency kit once; Vault then keeps it on that computer.

Things that change Windows are off until you turn them on, and then apply to that computer
only: starting at sign-in, opening .vault files with this copy, the browser extension's
link, and SSH_AUTH_SOCK for the SSH agent. Turn them off again in Vault's Settings before you
leave a computer you won't use again.

Before you use it
-----------------
- Your vault is as protected as in an installed copy: it opens only with your master
  password and your Secret Key.
- But any program on the computer can change the files of a portable copy (the installed
  version is in Program Files, where only an administrator can). Don't type your master
  password on a computer you don't trust.
- It doesn't update by itself. When a new version is out, Vault says so (Settings -> About,
  and the button in its title bar), and Install now downloads it, checks it against the
  release's signed manifest and puts it in this folder. Only vault-desktop.exe is updated
  that way; take vault.exe and vault-mcp.exe from the new zip when you want them newer too.

Making it a normal copy
-----------------------
Delete the file named "portable". Vault then keeps its files in your user's folder
(%LOCALAPPDATA%\vault) as a downloaded copy does, and replaces itself on updates. Your
settings in "data" aren't moved: copy what you need, or start again. For the safest set-up,
use the installer (Vault-Setup-<version>.exe) instead: it puts Vault in Program Files and
keeps it up to date for everyone on the computer.

Vault is free software under the GNU GPL, version 3 or later.
https://github.com/LUKER2DW/Password-manager
