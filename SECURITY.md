# Security policy

## Reporting a vulnerability

Report security bugs privately through GitHub: open the
[Security tab](https://github.com/wubeZ/dontrun/security) and choose
"Report a vulnerability". Don't open a public issue for them.

You'll get a reply within 7 days. Once a fix is released, the advisory
credits you unless you ask not to be named.

Only the latest release gets security fixes.

## What dontrun promises

dontrun reads files and reports what it finds. When it scans a folder or zip:

- It never runs anything from the project: no git, no hooks, no package
  manager, no interpreter.
- It never extracts a zip or writes into the scanned folder. Zips are read
  in place.
- It reads `.git` with its own object reader, never with the `git` binary.
- It stops at size, entry and compression limits, so a zip bomb or a
  hostile pack file can't exhaust memory or disk.
- Its output escapes terminal control codes and bidirectional characters, so
  a file can't rewrite what you see in the terminal.

When it scans a repo URL:

- It fetches only over `https://`, and refuses a redirect to any other
  scheme.
- It sends no credentials, reads no git config and runs no credential
  helper or other program.
- It keeps the fetched pack in memory and writes nothing to disk.
- It stops when the download passes `--max-total-size`, and indexes the pack
  with the same size limits as a local `.git`.

When it runs as `dontrun harden`:

- It reads only your own config files and runs no program, git included.
- It writes only with `--apply`, only the config files it lists, and only
  after asking, unless you pass `--yes`. It copies each file to a backup
  before it changes it.

When it runs as `dontrun guard` or `dontrun hook`:

- `guard` runs only the command you give it, found in a `PATH` folder
  outside the scanned folder, and only after the scan.
- `hook` writes only its cache file, under `$XDG_CACHE_HOME` or `~/.cache`,
  and never writes into the scanned folder.

Any way to break one of these is a security bug. Examples: a file that makes
dontrun run code, write a file, follow a symlink out of
the scanned folder, hang, or print raw escape codes.

## What it doesn't promise

dontrun looks for known ways code runs on its own. It is not an antivirus
and can't prove a project is safe.

- It misses code that only runs when you run the project yourself, such as
  a backdoor in `app.py` that starts with the server.
- It misses new tricks it has no rule for, and payloads written to dodge its
  patterns.
- A clean scan means "nothing found", not "safe". Open untrusted projects in
  a throwaway VM or container anyway.

A missed detection or a false positive is a normal bug. Report it with the
"Missed detection" or "False positive" issue form.
