# The GitHub Action

The dontrun action scans each pull request and reports only what the pull request adds that runs on its own: a new `postinstall` script, a VS Code task that runs when the folder opens, an AI agent hook, a git hook in a committed hooks folder. Files the project already had, such as its `setup.py` or `prepare` script, don't warn on every pull request. Each new finding shows as an annotation on its file in the pull request, and the job summary lists all of them.

## Usage

```yaml
name: dontrun

on:
  pull_request:

permissions:
  contents: read

jobs:
  dontrun:
    runs-on: ubuntu-latest
    steps:
      - uses: wubeZ/dontrun@7531702266d2591fa197230d23dec159ada776f2 # v0.10.0
```

Pin the action to the full commit SHA of a release tag, as above. The action runs dontrun from its own files at that commit, so the SHA pins the scanner too. The job needs no checkout step of its own.

To fail the check on new warnings too, and to leave test samples out:

```yaml
      - uses: wubeZ/dontrun@7531702266d2591fa197230d23dec159ada776f2 # v0.10.0
        with:
          fail-on: warning
          exclude: |
            tests/fixtures/*
```

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `min-severity` | `warning` | The lowest severity to report: `warning` or `critical`. |
| `fail-on` | `critical` | Fail the check when the pull request adds a finding of this severity or worse: `critical`, `warning` or `never`. |
| `exclude` | none | Globs, one per line, such as `tests/*`. Findings in matching paths aren't reported. |
| `sarif` | `false` | `true` uploads the new findings to GitHub code scanning. |

## Outputs

`new-critical` and `new-warnings` are the numbers of critical findings and warnings the pull request adds, after `min-severity` and `exclude`.

## Code scanning

With `sarif: true`, the new findings also show as code scanning alerts. The job needs `security-events: write`:

```yaml
jobs:
  dontrun:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: wubeZ/dontrun@7531702266d2591fa197230d23dec159ada776f2 # v0.10.0
        with:
          sarif: true
```

A pull request from a fork gets a read-only token, so the upload is skipped there with a notice. The annotations and the job summary still work.

## What it compares

On a pull request, GitHub builds a merge commit of the pull request into its base branch. The action fetches that commit and its parents, then runs `dontrun diff HEAD^1 HEAD`: the merge commit against the base it merged into. That's what merging the pull request would add.

Two findings match when they have the same severity, rule, path, message and snippet. The line isn't compared, so a script that only moved isn't new. A script whose command changed is new, and so is a warning that became critical. A file that moves to a new path is new at that path.

## Security

- The action runs only on `pull_request` events. On `pull_request_target`, which has a token that can write to the repo and access to its secrets, it stops with an error. So does any other event.
- dontrun runs nothing from the pull request. It reads both commits from `.git` with its own object reader and never runs git on them.
- The checkout keeps no credentials (`persist-credentials: false`), and the last step deletes it.
- dontrun runs from the action's own files with `python -I`, from a folder outside the checkout, so a pull request can't add a module that Python imports in its place. Its dependencies, dulwich and urllib3, are installed from PyPI as pure Python wheels pinned by hash in `action/requirements.txt`.
- Every action the action uses is pinned by commit SHA, and inputs reach its scripts only through environment variables.
- File names, messages and snippets come from the pull request. The annotations escape them so that they can't start a workflow command of their own, and the job summary puts them in code spans so that they can't add a link or an image.

## Limits

- The action runs on Linux and macOS runners, not Windows.
- GitHub shows a limited number of annotations per step. The job summary lists every finding.
- A pull request with a merge conflict has no merge commit, and GitHub doesn't run `pull_request` workflows for it until the conflict is fixed.
