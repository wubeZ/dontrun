# The scan page

The [scan page](https://wubez.github.io/dontrun/) runs dontrun in the browser, for people who won't install a command line tool. Drop a zip or a folder on it, or pick one, to get the same findings as `dontrun path --json`, with what each rule means and how to fix it. "Scan the sample" scans the same harmless copy of the Upwork repo as `dontrun demo`.

![The scan page after scanning the sample: two critical git hooks, with what to do about the selected one](scan-page.png)

## How it runs

The page runs the dontrun package, built from the same release tag as the one on PyPI and unchanged, in [Pyodide](https://pyodide.org), a build of Python for the browser, inside a web worker. The first visit downloads about 9 MB, which the browser keeps.

- A zip or a folder is mounted read-only, and the page reads only the bytes dontrun asks for, so a big project isn't copied into the tab's memory first. A folder's `.git` is scanned like the command line's, every branch and tag included. A finding only on old tags of the default branch is listed but doesn't make the verdict "Don't open this project".
- Nothing from the project is uploaded. The page has no server to send it to, and its content security policy blocks requests to other sites.
- The Offline lamp counts every request the page makes after the scanner loads, so you can see that it stays at 0.
- While a scan runs, the page shows which branch or tag it has reached, and Stop ends it.
- A critical result says what to do next, both before you open the project and after you already did.

Phones can pick only zips. When you pick a folder in Chrome or Edge, the browser asks to let the page view its files.

## What it doesn't do

The command line also scans repo links, checks your own settings with [`dontrun harden`](harden.md), and scans before a coding agent starts with [`dontrun guard`](agents.md).

## Build it yourself

`scripts/build_web.py` copies `web/`, builds the wheel, and downloads the dulwich wheel that `uv.lock` pins and Pyodide from npm, each checked against a SHA-256 hash:

```sh
uv run python scripts/build_web.py _site && python3 -m http.server -d _site
```

The pages workflow runs the same script on each release tag and publishes the result to GitHub Pages.
