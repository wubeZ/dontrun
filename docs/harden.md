# Check your own settings

```sh
dontrun harden
dontrun harden --json
dontrun harden --apply
```

`dontrun harden` checks the settings on your machine that block these attacks even when you forget to scan:

- git: a global `core.hooksPath` and `safe.bareRepository`
- VS Code, Cursor, Windsurf and VSCodium: automatic tasks and Workspace Trust
- your shell prompt: whether it runs `git status` when you `cd` into a folder
- npm and Yarn: install scripts
- direnv and mise: trusted paths that cover your home, Downloads or Desktop folder
- Claude Code and Codex: settings that start a project's MCP servers or run commands without asking, and whether `dontrun hook` is set up
- Gemini CLI and Copilot CLI: folder trust turned off, trusted folders that cover your home, Downloads or Desktop folder, and Copilot's `allow-all` permission mode

For each missing or risky setting it shows what the setting blocks, what it breaks, and the command or line that fixes it. It reads your own config files only, without running git, and changes nothing. It exits with 0 when every setting is in place and 1 when something is missing.

## Making the changes

`dontrun harden --apply` makes the changes it can, asking before each one, and `--yes` makes them all without asking. Before it changes a file, it copies it to a backup next to it, such as `~/.gitconfig.dontrun-20261225-120000.bak`. It keeps comments in the editors' `settings.json`, and refuses a Claude Code or Codex settings file with comments rather than drop them. It edits the git, editor, npm and Yarn settings, Claude Code's `enableAllProjectMcpServers`, and the `dontrun hook` setup. The rest, such as the shell prompt, trusted folders and permission modes, it lists for you to change by hand. Codex runs a new hook only after you trust it with `/hooks`.

## Two defaults worth knowing about

Cursor 3.34 runs a project's folder-open tasks with no prompt unless you set `task.allowAutomaticTasks` to `"off"` and turn Workspace Trust on.

A shell prompt that shows git status, such as oh-my-zsh's default theme or bash's `__git_ps1` with `GIT_PS1_SHOWDIRTYSTATE`, runs the `core.fsmonitor` command from a folder's `.git/config` as soon as you `cd` into it. powerlevel10k doesn't, because it reads the repo without running git.
