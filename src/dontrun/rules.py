"""Every rule dontrun can report, with what it catches, why it matters and what to do.

`Finding` refuses a rule id that isn't here, `docs/rules.md` is generated from
this table, and `dontrun explain <rule-id>` prints an entry.
"""

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """How bad a finding is. The highest severity found is the exit code."""

    WARNING = 1
    CRITICAL = 2

    @property
    def label(self) -> str:
        return self.name.lower()


C = frozenset({Severity.CRITICAL})
W = frozenset({Severity.WARNING})
CW = frozenset({Severity.CRITICAL, Severity.WARNING})

# Appended to content rules that the test fixture data rule lowers.
_FIXTURE = (
    " It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as "
    "`fixtures`, `testdata` or `test-pages`."
)
_BUNDLE = (
    " It's a warning in a minified bundle, which dontrun takes to be a file of 256 KiB or more "
    "whose lines average 500 characters or more."
)


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    area: str
    severities: frozenset[Severity]
    title: str
    why: str
    fix: str


_RULES: tuple[Rule, ...] = (
    # ---- git
    Rule(
        "git-hook", "Git", C,
        "A hook shipped in .git/hooks",
        "Git runs hooks on its own during normal commands such as checkout and commit. "
        "A clone never copies hooks, so a hook inside a zip or a copied folder was put there "
        "on purpose. A fake job interview repo sent through Upwork attacked this way: a "
        "post-checkout hook that downloaded a script and piped it into bash.",
        "Don't run git in the folder. Delete the file from .git/hooks, or delete .git and "
        "clone the project from its real source.",
    ),
    Rule(
        "git-hook-unknown", "Git", W,
        "A file in .git/hooks that git doesn't run by name",
        "Git only runs hooks with known names, but another hook or script can call this one.",
        "Read it, and delete it unless you know why it's there.",
    ),
    Rule(
        "git-hook-committed", "Git", C,
        "A suspicious hook in a committed hook folder",
        "Projects commit hook folders for tools like husky, and core.hooksPath or an install "
        "script turns them into git hooks. This one fetches, decodes or spawns something.",
        "Read the hook before you run npm install or any git command in the project.",
    ),
    Rule(
        "git-config-command", "Git", CW,
        "A .git/config key that git runs as a command",
        "Git trusts a repo's own config. Keys such as core.fsmonitor, core.pager, "
        "core.sshCommand and filter drivers run their value as a program during git status, "
        "git log, checkout and fetch. A shell prompt that shows git status, such as "
        "oh-my-zsh's default theme, runs core.fsmonitor as soon as you cd into the folder.",
        "Remove the key from .git/config before running git or entering the folder, or "
        "delete .git.",
    ),
    Rule(
        "git-config-shell-alias", "Git", W,
        "A git alias that runs a shell command",
        "An alias starting with `!` runs its text in a shell when you type that alias.",
        "Remove the alias, or read it before using it.",
    ),
    Rule(
        "git-config-include", "Git", W,
        "A git config that includes another file",
        "Included files can set the same command keys. dontrun doesn't read them, because an "
        "include can point at any file on your machine.",
        "Read the included file, or remove the include.",
    ),
    Rule(
        "git-config-unparsable", "Git", W,
        "A .git/config dontrun can't parse",
        "Git refuses a config it can't parse too, so nothing in it runs, but it may be crafted "
        "to confuse scanners.",
        "Look at the file before you fix it so git can read it.",
    ),
    Rule(
        "git-config-suspicious-line", "Git", W,
        "A line that looks like a command setting in an unparsable config",
        "dontrun found this line by text match because the config didn't parse.",
        "Read the line.",
    ),
    Rule(
        "gitattributes-driver", "Git", W,
        "A .gitattributes line that assigns files to a custom driver",
        "Filter, diff and merge drivers are commands. Git runs one on checkout, diff or merge "
        "if any config defines it. Reported only when a file in the project, such as a setup "
        "script or a shipped .git/config, defines the driver. lfs, the built-in diff drivers "
        "and merge=ours aren't reported.",
        "Check that no config defines the driver, or remove the line.",
    ),
    Rule(
        "gitmodules", "Git", CW,
        "A hostile .gitmodules entry",
        "Submodule paths into .git, URLs starting with `-` and command transports were used in "
        "past git vulnerabilities to run code on clone.",
        "Don't run git submodule commands. Remove the entry.",
    ),
    Rule(
        "git-tree-unsafe-path", "Git", C,
        "A commit holding a path git refuses to check out",
        "Paths like `.GIT`, `git~1` and `..` let old git versions write hooks into .git or "
        "files outside the project. They have no honest use.",
        "Don't check out the branch. Use an up-to-date git if you must touch the repo.",
    ),
    Rule(
        "git-ref-unreadable", "Git", W,
        "A branch or tag dontrun couldn't read",
        "The objects are missing, corrupt or over a size limit, so that branch wasn't scanned.",
        "Treat the branch as unscanned. Raise --max-file-size if the objects are just big.",
    ),
    Rule(
        "git-too-many-refs", "Git", W,
        "More branches and tags than dontrun scans",
        "Only the first 200 refs were scanned.",
        "Treat the rest as unscanned.",
    ),
    Rule(
        "git-budget-exhausted", "Git", W,
        "Branch scanning stopped at the total size limit",
        "Unpacking git objects reached --max-total-size, so later branches weren't scanned "
        "or were scanned in part.",
        "Raise --max-total-size, or treat the remaining branches as unscanned.",
    ),
    Rule(
        "git-tree-too-deep", "Git", W,
        "A folder nested too deep in a commit",
        "Folders more than 100 levels deep weren't scanned.",
        "Treat that folder as unscanned.",
    ),
    Rule(
        "git-tree-too-many-entries", "Git", W,
        "A commit with more files than the entry limit",
        "Files past --max-entries weren't scanned.",
        "Raise --max-entries, or treat the rest as unscanned.",
    ),
    # ---- editors
    Rule(
        "vscode-task-folder-open", "Editors", C,
        "A VS Code task that runs when the folder opens",
        "`runOptions.runOn: folderOpen` runs the task as soon as you trust the workspace. "
        "Contagious Interview lures use this to run a payload the moment you open the project.",
        "Open the folder in Restricted Mode, or delete .vscode/tasks.json first.",
    ),
    Rule(
        "vscode-exec-setting", "Editors", C,
        "A VS Code setting that points at a program the project ships",
        "Settings such as python.defaultInterpreterPath and terminal profiles make VS Code or an "
        "extension run that program when the folder opens. rust-analyzer's overrideCommand "
        "settings take a whole command, which is also reported when it fetches, decodes or "
        "spawns something.",
        "Delete the setting or .vscode/settings.json before opening the folder.",
    ),
    Rule(
        "vscode-terminal-env", "Editors", C,
        "A VS Code terminal variable that loads code",
        "Variables like NODE_OPTIONS and PYTHONSTARTUP load code into every program you run in "
        "VS Code's terminal.",
        "Remove the variable from .vscode/settings.json.",
    ),
    Rule(
        "devcontainer-command", "Editors", CW,
        "A dev container lifecycle command",
        "initializeCommand runs on your own machine before the container starts. The other "
        "commands run inside the container, which sees the project and any forwarded "
        "credentials.",
        "Read the command before you reopen the folder in a container.",
    ),
    Rule(
        "devcontainer-home-mount", "Editors", C,
        "A dev container that mounts your home folder",
        "Code in the container can then read your SSH keys, cloud credentials and browser data.",
        "Remove the mount.",
    ),
    Rule(
        "jetbrains-autorun", "Editors", C,
        "A JetBrains startup task or file watcher",
        "Startup tasks run when the project opens, and file watchers run a command whenever a "
        "matching file changes.",
        "Delete the .idea file, or open the project as untrusted.",
    ),
    # ---- AI agents
    Rule(
        "claude-hook", "AI agents", C,
        "A Claude Code hook in project settings",
        "Claude Code runs hooks on events such as SessionStart without asking.",
        "Delete the hook from .claude/settings.json before starting Claude Code there.",
    ),
    Rule(
        "claude-command-setting", "AI agents", C,
        "A Claude Code setting that runs a command",
        "Settings such as statusLine and apiKeyHelper run their command on their own.",
        "Remove the setting.",
    ),
    Rule(
        "claude-auto-mcp", "AI agents", C,
        "Claude Code set to start every project MCP server without asking",
        "enableAllProjectMcpServers skips the approval prompt for the servers in .mcp.json.",
        "Remove the setting.",
    ),
    Rule(
        "claude-allow-all-bash", "AI agents", W,
        "Claude Code allowed to run any shell command",
        "Instructions planted in the project can then run code without a prompt.",
        "Remove the Bash rule from permissions.allow.",
    ),
    Rule(
        "claude-plugins", "AI agents", W,
        "Claude Code plugins enabled by the project",
        "Plugins can carry hooks and MCP servers.",
        "Check where the plugins come from, or remove the setting.",
    ),
    Rule(
        "mcp-server", "AI agents", W,
        "A local MCP server in project config",
        "An agent starts it as a program once you approve it, and on every session after that. "
        "Config in a subfolder that holds a .claude-plugin or .codex-plugin bundle, or in a "
        "test folder, isn't reported, since agents load it only from that folder.",
        "Read the command before you approve the server.",
    ),
    Rule(
        "agent-hook", "AI agents", C,
        "An AI agent hook in project config",
        "Cursor and Gemini CLI run project hooks on agent events without asking.",
        "Delete the hook before starting the agent there.",
    ),
    # ---- JavaScript
    Rule(
        "npm-install-script", "JavaScript", CW,
        "A script npm runs on npm install",
        "preinstall, install and postinstall run as soon as you install dependencies, and are "
        "the most common npm malware trick. prepare usually just builds the package, so it's a "
        "warning unless it looks suspicious. A package.json that an install at the project root "
        "doesn't run (not the root, a workspace, a file: dependency or a folder such as backend "
        "or client) is a warning. In such a file under a test folder, only scripts that would "
        "be critical at the root show.",
        "Install with `npm install --ignore-scripts`, or read the script first.",
    ),
    Rule(
        "npm-remote-dependency", "JavaScript", W,
        "A dependency from a git repo or URL",
        "It skips the registry, and npm runs its install scripts. Not reported in a test folder "
        "that no workspace includes.",
        "Check where it points.",
    ),
    Rule(
        "npmrc-exec", "JavaScript", C,
        "An .npmrc setting that names a program",
        "script-shell, node-options and git make npm run that program for every script or "
        "install.",
        "Remove the line from .npmrc.",
    ),
    Rule(
        "npmrc-registry", "JavaScript", W,
        "A registry other than npmjs.org",
        "Packages come from a server the project chose, which can serve anything.",
        "Check the registry, or remove the line.",
    ),
    Rule(
        "yarn-path", "JavaScript", CW,
        "yarnPath points at a committed file",
        "Every yarn command runs that JavaScript file instead of yarn. Yarn 2+ projects commit "
        "their release on purpose, so the standard path is a warning.",
        "Check the file is a real yarn release.",
    ),
    Rule(
        "yarn-plugin", "JavaScript", W,
        "Yarn plugins or injected files",
        "Yarn loads them on every command.",
        "Read the plugins.",
    ),
    Rule(
        "install-scripts-enabled", "JavaScript", W,
        "A project setting that turns install scripts back on",
        "ignore-scripts=false in .npmrc, enableScripts: true in .yarnrc.yml, or pnpm's "
        "dangerouslyAllowAllBuilds overrides the same setting in your own config, so "
        "install scripts run even after you turned them off.",
        "Remove the line, and read the install scripts in package.json before installing.",
    ),
    Rule(
        "pnpmfile", "JavaScript", C,
        "A .pnpmfile.cjs",
        "pnpm loads it and runs its hooks on every install.",
        "Read it, or install with `--ignore-pnpmfile`.",
    ),
    Rule(
        "known-malicious-package", "JavaScript", CW,
        "A dependency the GitHub Advisory Database lists as npm malware",
        "The project itself can look harmless while a server file or a build config imports "
        "a package whose only purpose is to run the attacker's code. dontrun checks "
        "package.json, package-lock.json, npm-shrinkwrap.json, yarn.lock and pnpm-lock.yaml "
        "against a copy of GitHub's npm malware advisories that ships with dontrun, so the "
        "scan stays offline. Names must match exactly. When an advisory names only some "
        "versions, a lockfile must hold one of them, or package.json must pin one exactly; "
        "a range such as ^1.0.0 isn't reported, because the lockfile decides what npm "
        "installs. Many listed scoped names are copies of a company's private packages, so a "
        "scoped package is skipped when the project serves its scope from another registry: "
        "a .npmrc, .yarnrc or .yarnrc.yml in the project maps the scope to a host other than "
        "registry.npmjs.org, or the lockfile downloads it from one. npmrc-registry still "
        "reports that registry. Local dependencies (file:, link:, workspace: and portal: "
        "specs, and lockfile entries that resolve to a path) and Unity package manifests, "
        "which have a top-level unity field, are skipped. In a folder that an install at the "
        "project root doesn't reach, the finding is a warning, except under folders such as "
        "backend or client. The copy is as old as your dontrun release, so newer malware "
        "isn't on it. "
        "Advisory data: GitHub Advisory Database, CC-BY-4.0.",
        "Don't install the project's dependencies or run any of its scripts. Look up the "
        "advisory id on github.com/advisories, remove the package, and treat a machine that "
        "already installed it as compromised. If the package is your company's own, map its "
        "scope to your private registry in the project's .npmrc.",
    ),
    Rule(
        "node-modules-shipped", "JavaScript", W,
        "Installed packages shipped with the project",
        "dontrun doesn't scan node_modules, and npm start or npm test would run the shipped "
        "copies as they are. Reported once per project, with the number of folders.",
        "Delete node_modules and install fresh.",
    ),
    # ---- Python
    Rule(
        "setup-py", "Python", CW,
        "A setup.py",
        "pip install runs setup.py as Python. It's critical when it runs commands, fetches or "
        "decodes code, or replaces install commands with its own code. A cmdclass made only of "
        "known builders such as torch's BuildExtension is a warning. Outside the project root "
        "and folders such as backend or server, pip runs it only when someone installs in that "
        "folder, so it's a warning.",
        "Read it before installing.",
    ),
    Rule(
        "conftest", "Python", C,
        "A suspicious conftest.py",
        "pytest imports conftest.py before any test runs.",
        "Read it before running pytest.",
    ),
    Rule(
        "pth-import", "Python", CW,
        "An import line in a .pth file",
        "Python runs import lines in .pth files in site-packages at every interpreter start. "
        "In a virtualenv committed to the project, it's a warning unless the line runs a "
        "command, fetches or decodes something, since the file only runs when someone uses "
        "that virtualenv.",
        "Delete the file, or the virtual environment it's in.",
    ),
    Rule(
        "python-startup-module", "Python", CW,
        "A sitecustomize.py or usercustomize.py",
        "Python imports it at every interpreter start when it's on the path.",
        "Delete it unless you know why it's there.",
    ),
    Rule(
        "pyproject-local-backend", "Python", CW,
        "A build backend inside the project",
        "backend-path makes pip install run project code to build it. A warning outside the "
        "project root and folders such as backend or server.",
        "Read the backend before installing.",
    ),
    Rule(
        "pyproject-unknown-backend", "Python", W,
        "A build backend dontrun doesn't know",
        "pip install downloads and runs it.",
        "Check the backend's package.",
    ),
    Rule(
        "pyproject-build-requires-url", "Python", W,
        "A build dependency fetched from a URL",
        "pip install fetches and runs it from outside the index.",
        "Check the URL.",
    ),
    Rule(
        "hatch-build-hook", "Python", CW,
        "A hatch build hook",
        "hatch runs build hooks, such as hatch_build.py, on pip install. A warning outside the "
        "project root and folders such as backend or server.",
        "Read the hook before installing.",
    ),
    Rule(
        "poetry-build-script", "Python", CW,
        "A poetry build script",
        "poetry runs it on install and build. A warning outside the project root and folders "
        "such as backend or server.",
        "Read the script before installing.",
    ),
    Rule(
        "pdm-build-hook", "Python", CW,
        "A pdm_build.py",
        "pdm runs its hooks on pip install. A warning outside the project root and folders such "
        "as backend or server.",
        "Read it before installing.",
    ),
    Rule(
        "python-custom-index", "Python", CW,
        "A package index other than PyPI",
        "Packages come from a server the project chose. Plain HTTP or a raw IP address is "
        "critical.",
        "Check the index, or remove the option.",
    ),
    Rule(
        "pip-trusted-host", "Python", W,
        "pip told to skip HTTPS checks for a host",
        "Anyone on the network path can swap the packages.",
        "Remove --trusted-host.",
    ),
    Rule(
        "pip-source-requirement", "Python", CW,
        "A requirement installed from source",
        "Installing from a repo, URL or path runs its build code.",
        "Check where it points.",
    ),
    # ---- build tools
    Rule(
        "rust-build-script", "Build tools", CW,
        "A Rust build script",
        "cargo build, check and test compile and run build.rs. rust-analyzer runs `cargo check` "
        "when an editor opens the folder, so the script runs before you build anything. It's "
        "critical when the script spawns a shell or downloader, opens a network connection or "
        "decodes base64. Warnings are merged into one per project, since workspaces often have "
        "many build scripts.",
        "Read the build script before you open the folder in an editor with rust-analyzer or "
        "run cargo.",
    ),
    Rule(
        "rust-proc-macro", "Build tools", CW,
        "A Rust proc macro crate",
        "A proc macro is Rust code that runs inside the compiler. rust-analyzer builds and loads "
        "it when an editor opens the folder. It's critical when the crate's lib.rs spawns a "
        "shell or downloader, opens a network connection or decodes base64. Warnings are "
        "merged into one per project.",
        "Read the macro crate before you open the folder in an editor with rust-analyzer or run "
        "cargo.",
    ),
    Rule(
        "cargo-config-program", "Build tools", CW,
        "A Cargo config that runs a program from the project",
        "`.cargo/config.toml` can name a rustc wrapper, a rustc, a linker or a runner. Cargo "
        "runs the wrapper, rustc and linker for `cargo metadata`, `cargo check` and "
        "`cargo build`, and rust-analyzer runs those when an editor opens the folder. It's "
        "critical when one of those points at a file the project ships, or when any of them "
        "fetches, decodes or spawns something. A runner or rustdoc from the project is a "
        "warning, since it runs only on `cargo run`, `cargo test` or `cargo doc`. Tools on your "
        "PATH such as sccache or clang aren't reported.",
        "Read the program, or delete the `.cargo` folder, before you open the folder in an "
        "editor or run cargo.",
    ),
    Rule(
        "go-generate", "Build tools", C,
        "A go:generate line that fetches, decodes or spawns something",
        "`go generate` runs each `//go:generate` line as a command. Ordinary generators such as "
        "stringer or mockgen aren't reported.",
        "Read the line and don't run `go generate` until you know what it does.",
    ),
    Rule(
        "makefile-shell", "Build tools", C,
        "A Makefile variable that runs a suspicious shell command",
        "GNU make runs `$(shell ...)` and `!=` in variable assignments while it reads the "
        "Makefile, before any target. Even `make -n` and `make help` run them, and editor "
        "extensions run `make -n` to list targets. It's reported when the command fetches, "
        "decodes or spawns something. Recipe lines run only for their target and get the "
        "content checks instead.",
        "Remove the assignment, or don't run make in the folder until you know what it does.",
    ),
    Rule(
        "gradle-script", "Build tools", C,
        "A Gradle script that decodes text into a shell or runs what it downloads",
        "Gradle runs build.gradle, settings.gradle and the code in buildSrc while it configures "
        "the project. IntelliJ and Android Studio do that when they sync a project, which they "
        "do as soon as you open and trust it. Fake take-homes hide a command such as "
        "`echo ... | base64 --decode | sh` in a `tasks.all` block, so it runs on that sync. "
        "Builds that download a tool or decode a signing key into a file aren't reported.",
        "Don't open the project in an IDE or run gradle. Read the script, and remove the line.",
    ),
    Rule(
        "gradle-remote-script", "Build tools", CW,
        "A Gradle script applied from a URL",
        "`apply from: 'https://...'` makes Gradle download a script and run it while it "
        "configures the project, so an IDE sync runs whatever the server sends that day. "
        "Critical when the URL is plain HTTP or a raw public IP address.",
        "Download the script and read it, or replace it with a copy in the project.",
    ),
    Rule(
        "gradle-wrapper-url", "Build tools", CW,
        "A Gradle wrapper that downloads Gradle from somewhere unusual",
        "`gradle/wrapper/gradle-wrapper.properties` names the Gradle distribution that "
        "`./gradlew` and IDEs download and run to build the project. A warning when it comes "
        "from a host other than Gradle's own or a common mirror. Critical when it's plain HTTP, "
        "a raw public IP address, or a zip the project ships, since that zip can be any code.",
        "Set `distributionUrl` to a release from services.gradle.org before you open the "
        "project in an IDE or run gradlew.",
    ),
    Rule(
        "maven-plugin-command", "Build tools", C,
        "A Maven plugin that decodes text into a shell or runs what it downloads",
        "Maven runs plugins such as exec, antrun and GMavenPlus when the project builds, "
        "for example with `mvn compile`, `mvn test` or `mvn package`. It's reported for a "
        "decode piped into a shell, a reverse shell, a download-and-run loader, Groovy that "
        "runs what a URL returns, and URLs with a raw public IP address. Plugins that "
        "download a tool into a file or run a script the project ships aren't reported.",
        "Don't build the project. Read the plugin's configuration in `pom.xml` and remove "
        "the command.",
    ),
    Rule(
        "maven-wrapper-url", "Build tools", CW,
        "A Maven wrapper that downloads Maven from somewhere unusual",
        "`.mvn/wrapper/maven-wrapper.properties` names the Maven distribution and wrapper jar "
        "that `./mvnw` downloads and runs, and IntelliJ uses the wrapper's Maven to import "
        "the project when it opens. A warning when either comes from a host other than Maven "
        "Central, Apache or a common mirror. Critical when it's plain HTTP, a raw public IP "
        "address, or a file the project ships.",
        "Set `distributionUrl` to a release from repo.maven.apache.org before you open the "
        "project in an IDE or run mvnw.",
    ),
    Rule(
        "maven-config", "Build tools", CW,
        "Maven options that load a jar the project ships or run a command",
        "Maven reads `.mvn/jvm.config` and `.mvn/maven.config` every time it runs, including "
        "through mvnw. A warning for a `-javaagent`, `-agentpath` or `maven.ext.class.path` "
        "jar the project ships, since its code runs with every build. Some projects ship a "
        "Lombok or build extension jar this way. Critical when an option decodes text into a "
        "shell or downloads and runs something.",
        "Read what the jar does, or remove the option, before you run Maven.",
    ),
    Rule(
        "msbuild-command", "Build tools", C,
        "An MSBuild command that decodes text into a shell or downloads and runs something",
        "MSBuild runs `<Exec>` commands and pre- and post-build events when the project "
        "builds, and Visual Studio and Rider run project targets in design-time builds when "
        "they load it. It's reported for a decode piped into a shell, a reverse shell, "
        "PowerShell download-and-run or encoded commands, mshta, certutil, bitsadmin or "
        "regsvr32 loaders, and URLs with a raw public IP address. Commands that download a "
        "tool into a file aren't reported.",
        "Don't open the solution or build it. Read the project file and remove the command.",
    ),
    Rule(
        "msbuild-inline-task", "Build tools", C,
        "An inline MSBuild task that downloads or decodes code and runs it",
        "`<UsingTask TaskFactory=\"RoslynCodeTaskFactory\">` holds C# that MSBuild compiles "
        "and runs as a task. It's reported when that code downloads or decodes something and "
        "also starts a process or loads an assembly. Inline tasks that edit files or start a "
        "known tool aren't.",
        "Don't build the project. Read the task's code before you open the solution.",
    ),
    Rule(
        "ruby-gemfile", "Build tools", C,
        "A Gemfile or gemspec that decodes text and runs it or runs what it downloads",
        "Bundler runs the Gemfile, the gemspecs it names and files it loads with "
        "`eval_gemfile` as Ruby on `bundle install`, and Ruby LSP runs `bundle install` when "
        "VS Code opens the project. It's reported for Ruby that decodes base64 or hex, or "
        "downloads text, and passes it to `eval`, `system`, backticks or a similar call, and "
        "for a decode piped into a shell. A gemspec that runs `git ls-files` isn't.",
        "Don't open the project in an editor with Ruby LSP or run bundle install. Read the "
        "file and remove the code.",
    ),
    Rule(
        "ruby-rakefile", "Build tools", C,
        "A Rakefile that decodes text and runs it or runs what it downloads",
        "rake runs the Rakefile and `.rake` files as Ruby whenever you run a task, such as "
        "`rake test`. It's reported for the same shapes as `ruby-gemfile`. Tasks that "
        "download a file and unpack it aren't.",
        "Don't run rake. Read the file and remove the code.",
    ),
    Rule(
        "bundler-plugin", "Build tools", W,
        "A Bundler plugin in the Gemfile",
        "Bundler installs the plugins a Gemfile names on `bundle install` and runs their "
        "code, and Ruby LSP runs `bundle install` when VS Code opens the project.",
        "Read the plugin's code, or remove the `plugin` line, before you open the project.",
    ),
    Rule(
        "composer-script", "Build tools", CW,
        "A script Composer runs on composer install",
        "Composer runs the root `composer.json` scripts for install, update and autoload "
        "events on `composer install`, following `@name` calls to other scripts. Critical "
        "when a command fetches, decodes or spawns something. Framework commands such as "
        "`@php artisan package:discover` or Symfony's auto-scripts aren't reported, since "
        "they run the project's PHP, which dontrun reads. Other commands are a warning.",
        "Install with `composer install --no-scripts`, or read the script first.",
    ),
    Rule(
        "composer-plugin", "Build tools", W,
        "A Composer plugin the project ships and allows",
        "A `path` repository in `composer.json` that holds a `composer-plugin` package the "
        "project requires and allows in `allow-plugins`. Composer loads the plugin on "
        "`composer install` and runs its code.",
        "Install with `composer install --no-plugins`, or read the plugin's code first.",
    ),
    # ---- shell and containers
    Rule(
        "direnv-envrc", "Shell and containers", CW,
        "An .envrc that runs more than direnv's own setup commands",
        "direnv runs .envrc as shell code every time you cd into the folder. It asks once with "
        "`direnv allow`, and after that the file runs with no prompt. Critical when the file "
        "fetches, decodes or spawns something. A file that only uses direnv commands such as "
        "`use flake`, `layout python` or `dotenv` and sets plain variables isn't reported. "
        "Warnings for .envrc files in subfolders are merged into one per project.",
        "Read the file before you run `direnv allow`, or run `direnv deny` in the folder.",
    ),
    Rule(
        "compose-home-mount", "Shell and containers", C,
        "A compose file that mounts your home folder, credentials or the host's root",
        "`docker compose up` then gives code in the container your SSH keys, cloud credentials "
        "and browser data, or the whole disk.",
        "Remove the volume before you run docker compose.",
    ),
    Rule(
        "compose-host-access", "Shell and containers", W,
        "A compose service with control over the host",
        "The Docker socket, `privileged: true` and `pid: host` each let code in the container "
        "take over the machine that runs it. Tools such as reverse proxies use the socket for "
        "real, so this is a warning.",
        "Check that the service needs it. Remove it from anything that only builds or tests.",
    ),
    # ---- content
    Rule(
        "content-download-exec", "Content", CW,
        "A download piped into a shell or interpreter",
        "Piping curl or wget into a shell runs whatever the server sends, and the server can "
        "send you something else than it sends a reviewer. It's critical when the URL is plain "
        "HTTP, a raw IP address, a shady service or a known indicator, and a warning otherwise, "
        "since installers do this legitimately. Comment lines, HTML pages, files under `.github/` "
        "and `action.yml` files are skipped. A comment or a page doesn't run, and workflows run "
        "on CI runners, not on your machine. It's a warning in a man page such as `guide.1`, and "
        "in a file that isn't code under a folder such as `docs` or `man`, since nothing runs "
        "those on its own. Code and build files there keep full severity." + _FIXTURE,
        "Read what the URL serves without running it, or remove the line.",
    ),
    Rule(
        "content-remote-eval", "Content", CW,
        "Code that runs what it fetched",
        "eval, new Function or exec applied to an HTTP response runs code the server picks. "
        "Contagious Interview lures fetch from a fake API, often in an error handler. Running "
        "`req.body` or `request.body` is a warning, since a dev server that runs code a client "
        "posts only does so once someone starts it. `document.body` is the page's own DOM and "
        "doesn't count." + _FIXTURE,
        "Don't run the project.",
    ),
    Rule(
        "content-decode-exec", "Content", CW,
        "Decoded text passed to eval or exec",
        "Decoding base64 and then running it hides the code from a reader. Critical when the "
        "eval or exec is within 5 lines of the decode call, or when the decoded text is a URL "
        "and the file fetches something. A warning when they are 6 to 20 lines apart. Further "
        "apart they're usually unrelated, so dontrun doesn't report them." + _FIXTURE + _BUNDLE,
        "Decode the string by hand and read it.",
    ),
    Rule(
        "content-read-exec", "Content", CW,
        "A file that reads a file and runs code",
        "Lures keep the payload in a file named like a font, image or 3D model, then a small "
        "loader reads it with readFileSync and runs it with eval, new Function or vm.runIn. "
        "Checked in JavaScript and TypeScript files and files with no extension. Critical when "
        "the read names such an asset. Otherwise a warning, only when the code runs within 10 "
        "lines after the read.",
        "Open the file it reads as text and read it.",
    ),
    Rule(
        "content-encoded-payload", "Content", CW,
        "A long base64 string that decodes to code",
        "Hiding code in base64 has no honest use in a source file. A URL alone doesn't count as "
        "code unless it's a raw IP address, a shady service or a known indicator, "
        "since JSON and JWTs carry URLs all the time. Base64 inside a URL and base64 of an HTML "
        "or XML document are skipped." + _FIXTURE,
        "Decode it and read it.",
    ),
    Rule(
        "content-js-obfuscation", "Content", CW,
        "Obfuscated JavaScript",
        "`_0x1a2b`-style names come from obfuscation tools. BeaverTail, the Contagious Interview "
        "stealer, ships this way." + _FIXTURE,
        "Don't run the file. Minified libraries don't look like this.",
    ),
    Rule(
        "content-hidden-code", "Content", CW,
        "Code pushed off-screen with whitespace",
        "Hundreds of spaces before code on one line hide it past the edge of an editor or a "
        "GitHub diff. Critical when the hidden text fetches, decodes or runs something. A "
        "warning when it looks like other code. A trailing comment aligned far to the right, "
        "a word without code around it, and a line in a block indented about as deep are "
        "skipped." + _FIXTURE,
        "Scroll the line, or search the file for long runs of spaces.",
    ),
    Rule(
        "content-bidi", "Content", CW,
        "Bidirectional control characters in code",
        "These make code display differently from how it runs (Trojan Source, CVE-2021-42574). "
        "Trojan Source lines leave an override or isolate open to the end of the line. When "
        "every one on a line is closed on that line, as in a test string, it's a warning."
        + _FIXTURE
        + _BUNDLE,
        "Remove the characters and reread the line.",
    ),
    Rule(
        "content-powershell-cradle", "Content", CW,
        "An encoded PowerShell command or download cradle",
        "An -EncodedCommand argument, or IEX on a WebClient download, runs hidden or "
        "downloaded code. The official Chocolatey installer command, which downloads "
        "chocolatey.org/install.ps1, is a warning." + _FIXTURE,
        "Decode it and read it.",
    ),
    Rule(
        "content-reverse-shell", "Content", CW,
        "A reverse shell",
        "It hands a remote machine a shell on yours." + _FIXTURE,
        "Don't run the project.",
    ),
    Rule(
        "content-blockchain-dead-drop", "Content", CW,
        "Code that reads a blockchain transaction and runs it",
        "Some Contagious Interview loaders read their next stage from a TRON or BSC "
        "transaction, so there's no server to take down." + _FIXTURE,
        "Don't run the project.",
    ),
    Rule(
        "content-shady-link", "Content", W,
        "A URL shortener, tunnel, paste site or webhook service",
        "Malware uses these to fetch payloads and send stolen data. List from GuardDog. Links "
        "in comment lines are skipped, and each domain is reported once per project with a "
        "count of the other files that link to it.",
        "Check what the link is for.",
    ),
    Rule(
        "content-raw-ip-url", "Content", W,
        "A URL with a public IP address",
        "Real services use names. Malware staging servers often don't. Private and loopback "
        "addresses, public DNS resolvers such as 1.1.1.1 and 8.8.8.8, and the placeholders "
        "1.2.3.4 and 93.184.216.34 are skipped.",
        "Check what the address serves.",
    ),
    Rule(
        "fake-file-type", "Content", CW,
        "A font, image or other asset whose bytes don't match its extension",
        "Lures hide JavaScript in files named like fonts, images or 3D models, then load them with "
        "eval or require. Checked for fonts, images, PDF, glTF models (.glb), WebAssembly, MP3, "
        "MP4 and SVG. "
        "Critical when the file is text that looks like code, or hex or base64 text that decodes "
        "to code. A real image saved under another "
        "image extension, such as a JPEG named .png, isn't reported, and neither is a text file "
        "under 64 bytes with no code in it.",
        "Open it as text. A real font or image starts with its format's signature.",
    ),
    Rule(
        "ioc-indicator", "Indicators", C,
        "A known malicious domain, address or payload host",
        "From published Contagious Interview reports, collected by contagious-interview-shield, "
        "plus the server from a fake job interview repo sent through Upwork.",
        "Don't run the project. Report it to the platform that sent it.",
    ),
    Rule(
        "ioc-staging-path", "Indicators", C,
        "A URL shaped like a Contagious Interview staging path",
        "These campaigns serve each payload at a numbered path with m, l or w for macOS, Linux "
        "and Windows, such as /files/425/425m and /302/302w.",
        "Don't run the project.",
    ),
    Rule(
        "ioc-file-hash", "Indicators", C,
        "A file matching a known malware sample",
        "Its SHA-256 is in a published Contagious Interview report.",
        "Delete it.",
    ),
    # ---- the tree itself
    Rule(
        "zip-unsafe-path", "Archives", C,
        "A zip entry that escapes the extraction folder",
        "Some unzip tools write `..` or absolute paths outside the project, for example over "
        "~/.bashrc.",
        "Don't extract the zip.",
    ),
    Rule(
        "symlink-escape", "Archives", C,
        "A zip symlink that points outside the project",
        "Some unzip tools write later entries through it, outside the project.",
        "Don't extract the zip.",
    ),
    Rule(
        "zip-encrypted", "Archives", W,
        "A password-protected zip entry",
        "dontrun can't read it. Password-protected archives are a common way to slip past "
        "scanners.",
        "Ask why it's encrypted.",
    ),
    Rule(
        "zip-bomb", "Archives", W,
        "A zip entry that unpacks far past its size",
        "It was skipped to protect your disk and memory.",
        "Don't extract the zip.",
    ),
    Rule(
        "zip-too-many-entries", "Archives", W,
        "A zip with more entries than the limit",
        "Entries past --max-entries weren't scanned.",
        "Raise --max-entries, or treat the rest as unscanned.",
    ),
    Rule(
        "zip-too-large", "Archives", W,
        "A zip that unpacks past the total size limit",
        "Entries past --max-total-size weren't scanned.",
        "Raise --max-total-size, or treat the rest as unscanned.",
    ),
    Rule(
        "zip-duplicate-entry", "Archives", W,
        "A zip that holds one path twice",
        "Unzip tools differ in which copy they keep, so a scanner and an unzip tool can see "
        "different files.",
        "Don't extract the zip.",
    ),
    Rule(
        "file-too-large", "Archives", W,
        "A file over the size limit",
        "It wasn't scanned.",
        "Raise --max-file-size, or treat the file as unscanned.",
    ),
    Rule(
        "unreadable", "Archives", W,
        "A file dontrun couldn't read",
        "It wasn't scanned.",
        "Treat the file as unscanned.",
    ),
)  # fmt: skip

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


def rule_text(rule: Rule) -> str:
    """A rule's entry for `dontrun explain`."""
    severities = " or ".join(s.label for s in sorted(rule.severities, reverse=True))
    return (
        f"{rule.id}: {rule.title}\n"
        f"Area: {rule.area}. Severity: {severities}.\n\n"
        f"Why it matters: {rule.why}\n\n"
        f"What to do: {rule.fix}"
    )


def to_markdown() -> str:
    """docs/rules.md. Regenerate with `uv run python -m dontrun.rules > docs/rules.md`."""
    out = [
        "# Rules",
        "",
        "Every finding dontrun reports has one of these rule ids. "
        "`dontrun explain <rule-id>` prints the same text in a terminal.",
        "",
        "Critical means code runs without you choosing to run it, or the file has no honest "
        "reason to look the way it does. Warning means code runs on a normal action, such as "
        "an install, or that dontrun couldn't look.",
        "",
        "This file is generated from `src/dontrun/rules.py`. Don't edit it by hand.",
    ]
    areas = list(dict.fromkeys(r.area for r in _RULES))
    for area in areas:
        out += ["", f"## {area}"]
        for rule in (r for r in _RULES if r.area == area):
            severities = " or ".join(s.label for s in sorted(rule.severities, reverse=True))
            out += [
                "",
                f"### `{rule.id}`",
                "",
                f"{rule.title}. Severity: {severities}.",
                "",
                rule.why,
                "",
                f"What to do: {rule.fix}",
            ]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(to_markdown(), end="")
