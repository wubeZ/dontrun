# Scanning

```sh
dontrun path/to/folder
dontrun path/to/project.zip
dontrun https://github.com/owner/repo              # fetch into memory, then scan
dontrun path/to/folder --json
dontrun path/to/folder --sarif > dontrun.sarif # for GitHub code scanning
dontrun path/to/folder --no-branches            # skip branches and tags
dontrun path/to/folder --min-severity critical  # hide warnings
dontrun path/to/folder --exclude 'docs/*'       # hide findings by path
dontrun explain                                 # list every rule
dontrun explain content-remote-eval             # what a rule means and how to fix it
```

## Critical and warning

Critical means code runs without you choosing to run it, or a file has no honest reason to look the way it does. Warning means code runs on a normal action, such as `npm install`, or that dontrun couldn't look.

Expect warnings on ordinary projects. Many honest projects build with a `prepare` script, run a known tool such as `patch-package` from `postinstall`, or ship a `setup.py`. dontrun warns about each of these. A warning names what will run and when, so read it before you take that action. Only a critical finding means you shouldn't open the project. `dontrun explain RULE` says what a rule means, and `--min-severity critical` hides warnings.

## Exit codes

Exit codes are 0 for nothing found, 1 for warnings, 2 for at least one critical finding, and 3 when dontrun couldn't scan the target. The exit code counts only the findings left after `--min-severity` and `--exclude`. A finding only on old tags counts as a warning, even when it's critical, as [Branches and tags](#branches-and-tags) explains.

## Branches and tags

Every check also runs on every branch and tag in the project's `.git`, read from the object store without checking anything out. The default branch, the one `HEAD` names, is scanned first. A finding that's only on a branch names it, since checking that branch out brings the file in, and it counts toward the verdict like any other. `--no-branches` scans only the files as given.

A finding that's on no branch and only on tags that are earlier commits of the default branch is listed apart, under "Only on old tags". Old releases of a project often have install scripts or download commands that the project has since removed, and checking out a branch doesn't bring them back. Such a finding keeps its severity, but it counts toward the verdict and the exit code as a warning. A tag that isn't in the default branch's history, such as one on a commit of its own, counts like a branch, because a brief can tell you to check it out. So does a tag dontrun can't trace back to the default branch, for example because history is missing in a shallow clone.

## Repo links

A repo URL is fetched over HTTPS into memory: every branch and tag, up to 200, with nothing checked out or written to disk. That way you can check a link before you clone it. It works with any host that serves git over HTTPS, such as GitHub, GitLab, Bitbucket, Codeberg, Gitea and Forgejo. A link to a page of the repo, such as `.../tree/main` or `.../-/blob/main/package.json`, scans the whole repo. A clone checks out the default branch, so its findings are reported like files in a folder, without a branch name. `--no-branches` fetches only the default branch. `--max-file-size` and `--max-total-size` apply to the fetch as they do to a zip. dontrun fetches only public repos over `https://`. It sends no credentials and reads no git config. For a private repo, download a zip and scan that.

## Comparing two commits

`dontrun diff BASE HEAD` reports only the findings that HEAD adds compared with BASE, such as what a branch adds to `main`. It reads both commits from `.git`, the way it reads branches, and doesn't look at the working tree. `--repo PATH` names the folder that holds `.git`.

```sh
dontrun diff main my-branch
dontrun diff HEAD^1 HEAD --repo path/to/clone   # a merge commit against its base
```

A revision is a commit SHA-1, `HEAD`, or a branch or tag name, followed by any number of `^` or `^N` parent steps. Two findings match when they have the same severity, rule, path, message and snippet, so a finding that only moved to another line isn't new. The exit code counts only the new findings: 0 for none, 1 for warnings, 2 for critical, and 3 when dontrun couldn't compare. `--json`, `--sarif`, `--min-severity` and `--exclude` work as they do for a scan. `--github` prints GitHub Actions annotations and writes a job summary and step outputs, and `--sarif-file FILE` also writes SARIF. [The GitHub Action](action.md) runs it on each pull request.

## JSON

`--json` output has a `schema_version`, and [schema.json](schema.json) describes it. `verdict` is `critical`, `warning` or `clean`, the word for the exit code. Each finding's `old_tags` is true when it's only on old tags. `summary` counts every finding listed, old tags included.

## GitHub code scanning

`--sarif` prints SARIF 2.1.0. To see findings as code scanning alerts on GitHub, upload it from a workflow with `security-events: write` permission:

```yaml
- run: uvx dontrun . --sarif > dontrun.sarif || true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: dontrun.sarif
```

Code scanning only shows files from the branch it checked out. A finding that's only on other branches keeps its path, and its message names the branches. Findings only on old tags are left out of the SARIF results, and `runs[0].properties.oldTagFindings` says how many there were. `--json` lists them.
