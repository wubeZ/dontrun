# dontrun

dontrun checks a repo or zip for code that runs on its own before you open, install, test or commit it. It only reads files. It never runs git or anything else from the project, and it reads zips without extracting them. Use it from the command line, or drop a zip or a folder on the [scan page](https://wubez.github.io/dontrun/) and install nothing.

[Scan in your browser](https://wubez.github.io/dontrun/) · [Documentation](#documentation) · [Rules](https://github.com/wubeZ/dontrun/blob/main/docs/rules.md) · [Roadmap](https://github.com/wubeZ/dontrun/blob/main/ROADMAP.md) · [Security policy](https://github.com/wubeZ/dontrun/blob/main/SECURITY.md) · [Changelog](https://github.com/wubeZ/dontrun/blob/main/CHANGELOG.md)

![dontrun demo finds two git hooks that pipe a download into bash](https://raw.githubusercontent.com/wubeZ/dontrun/main/docs/demo.gif)

## Why

In December 2026 a job post on Upwork sent a zip of a "take-home assessment". The zip held a git repo with two hooks in `.git/hooks`. `post-checkout` and `pre-commit` both ran `curl ... | bash` against a server that served a payload for macOS, Linux or Windows. `Assessment.md` on `main` was empty, and the brief was on an `assessment` branch, so the first thing a candidate would do is `git checkout assessment`, which runs the hook.

A cloned repo never brings hooks with it, but a zip does. Fake interviews like this one, often called Contagious Interview, also hide code in `postinstall` scripts, VS Code tasks that run when you open the folder, AI agent settings, and obfuscated config files. dontrun looks for all of them.

## What it does

- **Scans a folder or a zip.** Every file, and every branch and tag in its `.git`, read without checking anything out. Each finding is critical or a warning, and `dontrun explain` says what its rule means and how to fix it ([Scanning](https://github.com/wubeZ/dontrun/blob/main/docs/usage.md)).
- **Scans a repo link.** `dontrun https://github.com/owner/repo` fetches every branch and tag into memory, so you can check a link before you clone it. It works with any host that serves git over HTTPS ([Repo links](https://github.com/wubeZ/dontrun/blob/main/docs/usage.md#repo-links)).
- **Runs in the browser.** The [scan page](https://wubez.github.io/dontrun/) runs the same scanner on a zip or a folder, uploads nothing, and says what to do after a critical result ([The scan page](https://github.com/wubeZ/dontrun/blob/main/docs/scan-page.md)).
- **Checks your own settings.** `dontrun harden` checks the git, editor, shell prompt, package manager, direnv and AI agent settings that block these attacks even when you forget to scan, and `--apply` makes the changes after a backup ([Check your own settings](https://github.com/wubeZ/dontrun/blob/main/docs/harden.md)).
- **Scans before a coding agent starts.** `dontrun guard claude` starts Claude Code or Codex only when the folder has nothing critical, and `dontrun hook` blocks the first prompt in a folder that does ([Coding agents](https://github.com/wubeZ/dontrun/blob/main/docs/agents.md)).
- **Checks pull requests.** The GitHub Action reports only what a pull request adds that runs on its own, as annotations on its files, and can upload them to code scanning ([The GitHub Action](https://github.com/wubeZ/dontrun/blob/main/docs/action.md)).
- **Fits into CI.** `--json` has a schema, `--sarif` feeds GitHub code scanning, and the exit code says whether anything critical turned up ([Scanning](https://github.com/wubeZ/dontrun/blob/main/docs/usage.md#github-code-scanning)).

<img src="https://raw.githubusercontent.com/wubeZ/dontrun/main/docs/scan-page.png" alt="The scan page after scanning the sample: two critical git hooks, with what to do about the selected one" width="100%">

## Quickstart

```sh
uv tool install dontrun     # or: pipx install dontrun
dontrun demo                # scan a harmless copy of the Upwork repo
dontrun path/to/assessment.zip
```

`dontrun demo` builds the sample in memory and writes nothing to disk. Its hooks point at `203.0.113.1`, an address reserved for documentation that never routes.

To check a zip or a folder without installing anything, drop it on the [scan page](https://wubez.github.io/dontrun/). "Scan the sample" there scans the same harmless copy.

Expect warnings on ordinary projects. Many honest projects build with a `prepare` script, run a known tool such as `patch-package` from `postinstall`, or ship a `setup.py`. A warning names what will run and when, so read it before you take that action. Only a critical finding means you shouldn't open the project. `dontrun explain RULE` says what a rule means, and `--min-severity critical` hides warnings.

## GitHub Action

Add this workflow to report what each pull request adds that runs on its own. A project's existing `setup.py` or `prepare` script doesn't warn on every pull request, only a new or changed one does.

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

The check fails on a new critical finding. [docs/action.md](https://github.com/wubeZ/dontrun/blob/main/docs/action.md) lists the inputs, covers code scanning and pull requests from forks, and explains what the action compares.

## What it checks

Every rule, with why it matters and how to fix it, is in [docs/rules.md](https://github.com/wubeZ/dontrun/blob/main/docs/rules.md).

- Git: hooks shipped in any `.git/hooks` folder (always critical, since a clone never brings them), suspicious hooks in committed hook folders such as `.husky`, `.git/config` keys that git runs as commands, custom `.gitattributes` drivers, and hostile `.gitmodules` paths and URLs.
- Branches and tags: every check also runs on every branch and tag, read from the object store without checking anything out. A finding that's only on a branch names it, since checking that branch out brings the file in. A finding only on old tags of the default branch, such as an install script a project dropped years ago, is listed apart and doesn't make the verdict critical.
- Editors: VS Code tasks that run on folder open, settings that point VS Code at a program the project ships, terminal variables such as `NODE_OPTIONS`, dev container commands and home folder mounts, and JetBrains startup tasks and file watchers.
- AI agents: Claude Code hooks and command settings, `enableAllProjectMcpServers`, MCP servers for Claude Code, Cursor, VS Code, Gemini CLI, Roo and Kiro, and Cursor and Gemini hooks.
- JavaScript: install scripts (following `npm run` chains), dependencies that GitHub lists as npm malware (checked offline against a copy that ships with dontrun), git and URL dependencies, `.npmrc` program settings and registries, `yarnPath`, `.pnpmfile.cjs`, and shipped `node_modules`.
- Python: `setup.py`, suspicious `conftest.py`, `.pth` import lines, `sitecustomize.py`, in-tree build backends, hatch, poetry and pdm build hooks, and package indexes other than PyPI.
- Build tools: Rust build scripts and proc macros, which rust-analyzer runs when an editor opens the folder, Cargo config programs such as a `rustc-wrapper` the project ships, `go:generate` lines and Makefile `$(shell ...)` assignments that fetch, decode or spawn something, Gradle scripts that IntelliJ and Android Studio run on sync and the Gradle wrapper's download URL, Maven plugins that decode into a shell or run what they download, the Maven wrapper's download URL and jars `.mvn` config loads, MSBuild commands and inline tasks that Visual Studio and Rider can run when they load a project, Gemfiles, gemspecs and Rakefiles that decode text and run it or run what they download, Bundler plugins, and Composer install scripts and plugins the project ships.
- Shell and containers: `.envrc` files that run more than direnv's own setup commands, and docker compose files that mount your home folder, credentials, the host's root or the Docker socket, or that use `privileged: true` or `pid: host`.
- File contents: downloads piped into a shell, `eval` of a network response, decoded strings that get executed, base64 that decodes to code, obfuscator output, code pushed off-screen with whitespace, bidirectional control characters, PowerShell download cradles, reverse shells, payloads fetched from blockchain APIs, webhook and paste services, and URLs to raw IP addresses.
- Indicators: domains, addresses, strings, file hashes and staging URL paths from known fake job interview campaigns.
- Fake file types: fonts, images and other binary formats whose bytes don't match their extension, such as a `.woff2` that holds JavaScript.
- Zips: `..` or absolute paths, symlinks that point outside the project, password-protected entries, and zip bombs.

## The security model

dontrun reads projects that may be built to attack whoever opens them. These are the rules it follows:

- **It runs nothing from the project.** It never runs a script, a hook or a build step, and never starts a program the project ships.
- **It never runs git.** A folder's `.git/config` can make git run a command on `git status` or `git log`, so dontrun reads `.git` with its own object reader instead of the `git` binary.
- **It extracts and writes nothing.** Zips are read in place, and a repo link is fetched into memory. Symlinks are listed, never followed.
- **It stops at limits.** By default 50 MB per file, 500 MB in total, 100,000 entries and a compression ratio of 100:1. Flags can raise each one.
- **It escapes its output.** Terminal control codes from the project, such as in a file name or a snippet, are escaped before they're printed.
- **The scan page uploads nothing.** It has no server to send a project to, and its content security policy blocks requests to other sites.

A clean scan means dontrun found nothing it has a rule for. It doesn't catch a backdoor that only runs when you start the app yourself. Open untrusted projects in a throwaway VM or container anyway. [SECURITY.md](https://github.com/wubeZ/dontrun/blob/main/SECURITY.md) lists what counts as a security bug and how to report one privately.

## Documentation

| | |
| --- | --- |
| [Scanning](https://github.com/wubeZ/dontrun/blob/main/docs/usage.md) | Every flag, critical and warning, exit codes, repo links, JSON and SARIF |
| [The scan page](https://github.com/wubeZ/dontrun/blob/main/docs/scan-page.md) | How the browser version runs, and what it can't do |
| [Check your own settings](https://github.com/wubeZ/dontrun/blob/main/docs/harden.md) | `dontrun harden`: what it checks and what `--apply` changes |
| [The GitHub Action](https://github.com/wubeZ/dontrun/blob/main/docs/action.md) | Scanning pull requests for what they add, inputs, code scanning and forks |
| [Coding agents](https://github.com/wubeZ/dontrun/blob/main/docs/agents.md) | `dontrun guard` and `dontrun hook` for Claude Code and Codex |
| [Rules](https://github.com/wubeZ/dontrun/blob/main/docs/rules.md) | Every rule, why it matters and how to fix it |
| [JSON schema](https://github.com/wubeZ/dontrun/blob/main/docs/schema.json) | The `--json` output format |

## Contributing

[CONTRIBUTING.md](https://github.com/wubeZ/dontrun/blob/main/CONTRIBUTING.md) says how to set up, run the checks, build the scan page and add a rule.

## Credit

The indicator list comes from [contagious-interview-shield](https://github.com/aldian/contagious-interview-shield), and the webhook and paste service list from [GuardDog](https://github.com/DataDog/guarddog). The list of malicious npm packages comes from the [GitHub Advisory Database](https://github.com/advisories), licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). See [NOTICE](https://github.com/wubeZ/dontrun/blob/main/NOTICE).

## License

[Apache-2.0](https://github.com/wubeZ/dontrun/blob/main/LICENSE)
