# Contributing

A missed detection or a false positive is the most useful report. Use the "Missed detection" or "False positive" issue form, with a defanged sample if you can. Report security bugs privately, as [SECURITY.md](SECURITY.md) describes.

## Set up and check

You need [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run pyright
```

A pull request needs all four to pass.

## Other tasks

```sh
uv run python -m dontrun.rules > docs/rules.md   # after changing a rule
GITHUB_TOKEN=... uv run python scripts/update_malicious_packages.py  # refresh the npm malware list
uv run python scripts/update_action_requirements.py  # after uv.lock changes dulwich or urllib3
uv run python scripts/build_web.py _site && python3 -m http.server -d _site  # build and serve the scan page
vhs docs/demo.tape                               # retake the recording
```

## Rules for changes

- Follow the design rules in [ROADMAP.md](ROADMAP.md#design-rules). Breaking one is a security bug.
- A new check reports through a rule in `src/dontrun/rules.py`. Regenerate `docs/rules.md` after you add or change one.
- Test samples are defanged and build hostile strings at runtime, so the repo never holds a working payload.
- Commits follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/).
