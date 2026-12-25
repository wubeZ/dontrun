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

Exit codes are 0 for nothing found, 1 for warnings, 2 for at least one critical finding, and 3 when dontrun couldn't scan the target. The exit code counts only the findings left after `--min-severity` and `--exclude`.

## Branches and tags

Every check also runs on every branch and tag in the project's `.git`, read from the object store without checking anything out. A finding that's only on a branch names it, since checking that branch out brings the file in. `--no-branches` scans only the files as given.

## Repo links

A repo URL is fetched over HTTPS into memory: every branch and tag, up to 200, with nothing checked out or written to disk. That way you can check a link before you clone it. It works with any host that serves git over HTTPS, such as GitHub, GitLab, Bitbucket, Codeberg, Gitea and Forgejo. A link to a page of the repo, such as `.../tree/main` or `.../-/blob/main/package.json`, scans the whole repo. `--no-branches` fetches only the default branch. `--max-file-size` and `--max-total-size` apply to the fetch as they do to a zip. dontrun fetches only public repos over `https://`. It sends no credentials and reads no git config. For a private repo, download a zip and scan that.

## JSON

`--json` output has a `schema_version`, and [schema.json](schema.json) describes it.

## GitHub code scanning

`--sarif` prints SARIF 2.1.0. To see findings as code scanning alerts on GitHub, upload it from a workflow with `security-events: write` permission:

```yaml
- run: uvx dontrun . --sarif > dontrun.sarif || true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: dontrun.sarif
```

Code scanning only shows files from the branch it checked out. A finding that's only on other branches keeps its path, and its message names the branches.
