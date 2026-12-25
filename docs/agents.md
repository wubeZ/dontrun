# Scan before a coding agent starts

A project can start code in Claude Code or Codex once you trust the folder, through its own hooks or MCP servers. dontrun has two ways to scan the folder first.

## dontrun guard

`dontrun guard` scans the current folder and starts the agent only when the scan finds nothing critical:

```sh
dontrun guard claude
dontrun guard codex
dontrun guard --anyway claude   # start it even after critical findings
```

It prints the report, then replaces itself with the command you gave. It looks the command up only in `PATH` folders outside the project, so a `claude` file inside the project never runs. It exits with 2 and starts nothing when the scan finds something critical.

## dontrun hook

As a backup for agents you start without `guard`, `dontrun hook` runs before your first prompt in each folder. It blocks the prompt when the folder has critical findings and shows warnings without blocking.

`dontrun hook --print-config` prints the block to add to `~/.claude/settings.json` or `~/.codex/hooks.json`. Codex asks you to trust a new hook with `/hooks` before it runs.

The hook can't stop a project's own `SessionStart` hook, which runs before your first prompt, so `guard` is the stronger of the two. To use the agent in a blocked folder anyway, run `dontrun hook --allow FOLDER`. The hook remembers scanned and allowed folders in `~/.cache/dontrun/hook.json`, and [`dontrun harden`](harden.md) checks that it is set up.
