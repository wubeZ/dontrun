// The scan page. worker.js runs dontrun; this file reads the dropped zip or
// folder, shows the result as a queue, and keeps the two lamps honest.
// Everything from the project (paths, messages, snippets, branch names) is
// set with textContent, never as HTML.

// dontrun's own default file count limit. Listing a folder stops one past
// it, so the scanner still reports that the folder was too big.
const MAX_FOLDER_FILES = 100_000;

const $ = (id) => document.getElementById(id);
// Phones can't pick a folder, and a cloned project rarely lives on one.
// A phone has no fine pointer, such as a mouse or a trackpad.
const canPickFolders = matchMedia("(any-pointer: fine)").matches;
const startHint = canPickFolders ? "Drop a zip or a folder" : "Choose a zip";
const scrollMode = () => (matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth");
const app = $("app");
const input = $("file");
const folderInput = $("folder");
const rows = $("rows");
const verdictTitle = $("verdict-title");
const verdictDetail = $("verdict-detail");
const detailEmpty = $("detail-empty");
const detailBody = $("detail-body");
const lampSealed = $("lamp-sealed");
const lampOffline = $("lamp-offline");
const netText = $("net-text");

let worker = null;
let ready = false;
let queued = null;
let nextId = 0;
let currentId = null;
// True while the worker is scanning. Stopping then means replacing it.
let busy = false;
// Bumped by Stop, so a folder listing in progress knows to give up.
let walkId = 0;
// Set by Stop, so the restarted scanner says the scan stopped.
let stopped = false;
let result = null;
let filter = "all";
let selected = 0;
// "Scan another" opens the same picker as the last scan.
const chooseZip = () => input.click();
let lastPicker = chooseZip;

// Offline lamp: every request the page or the worker makes after the
// scanner has loaded. The page's security policy blocks other sites, and
// this count shows that nothing goes to this site either.
let requests = 0;
let counting = false;
let countingSince = Infinity;

function showRequests() {
  if (!counting) return;
  lampOffline.dataset.on = requests === 0 ? "true" : "alert";
  netText.textContent =
    requests === 0
      ? "0 requests since the scanner loaded"
      : `${requests} ${requests === 1 ? "request" : "requests"} since the scanner loaded`;
}

// Entries arrive in batches, so each is judged by when its request started.
new PerformanceObserver((list) => {
  const count = list.getEntries().filter((e) => e.startTime >= countingSince).length;
  if (!count) return;
  requests += count;
  showRequests();
}).observe({ type: "resource" });

function setState(state, title, detail) {
  app.dataset.state = state;
  verdictTitle.textContent = title;
  verdictDetail.textContent = detail;
}

function count(n) {
  return n.toLocaleString("en");
}

function plural(n, one, many) {
  return `${count(n)} ${n === 1 ? one : many}`;
}

function onWorkerMessage({ data }) {
  if (data.type === "requests") {
    requests += data.count;
    showRequests();
  } else if (data.type === "ready") {
    ready = true;
    $("version").textContent = data.version;
    lampSealed.dataset.on = "true";
    // Start counting once the page's own fonts have loaded too, so the
    // count covers only what happens after everything the page needs is in.
    document.fonts.ready.then(() => {
      countingSince = performance.now();
      counting = true;
      showRequests();
    });
    if (queued) {
      const job = queued;
      queued = null;
      run(job);
    } else if (stopped) {
      stopped = false;
      setState("idle", "Scan stopped", `Nothing was scanned. ${startHint} to start again.`);
    } else {
      setState("idle", "Nothing scanned yet", `${startHint} to see what in it would run on its own.`);
    }
  } else if (data.type === "failed") {
    setState("error", "The scanner didn't start", `Reload the page to try again, or use the command line. The error was: ${data.message}`);
  } else if (data.id !== currentId) {
    // A message about a scan the person has since replaced or stopped.
  } else if (data.type === "progress") {
    verdictDetail.textContent = `Checking git branches and tags: ${count(data.number)} of ${count(data.total)}.`;
  } else if (data.type === "result") {
    busy = false;
    show(data.result);
  } else {
    busy = false;
    setState("error", "The scan stopped with an error", `Open an issue on GitHub with where the project came from, if you can share that. The error was: ${data.message}`);
  }
}

function startWorker() {
  ready = false;
  worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  worker.onmessage = onWorkerMessage;
}
startWorker();

// Python can't be interrupted mid-scan, so Stop ends the worker and starts
// a new one. The browser has the scanner cached, so that takes a second or
// two. The reload isn't counted on the Offline lamp; counting resumes once
// the new scanner is ready.
function stop() {
  walkId++;
  currentId = null;
  if (!busy) {
    setState("idle", "Scan stopped", `Nothing was scanned. ${startHint} to start again.`);
    return;
  }
  busy = false;
  stopped = true;
  countingSince = Infinity;
  worker.terminate();
  setState("loading", "Stopping the scan", "Starting a fresh scanner.");
  startWorker();
}

const note = $("note");

function clearResult() {
  result = null;
  note.hidden = true;
  note.replaceChildren();
  rows.replaceChildren();
  detailBody.hidden = true;
  detailEmpty.hidden = false;
  for (const span of document.querySelectorAll("[data-count]")) span.textContent = "0";
  $("refs-note").textContent = "";
  $("next").hidden = true;
  for (const details of document.querySelectorAll("#next details")) details.open = false;
}

function run(job) {
  if (!ready) {
    queued = job;
    setState("loading", `${job.name} is next`, "The scanner is still loading. The first visit downloads about 9 MB.");
    return;
  }
  currentId = ++nextId;
  busy = true;
  $("again").hidden = true;
  setState("scanning", `Scanning ${job.name}`, "Checking every file. Git branches and tags come next, if it has any.");
  if (job.sample) {
    worker.postMessage({ id: currentId, sample: true });
  } else if (job.files) {
    worker.postMessage({ id: currentId, name: job.name, files: job.files });
  } else {
    // A File is a reference to the file on disk, so posting it copies nothing.
    worker.postMessage({ id: currentId, name: job.name, file: job.file });
  }
}

function scanFile(file) {
  clearResult();
  $("zip-name").textContent = file.name;
  if (!/\.zip$/i.test(file.name) && file.type !== "application/zip") {
    setState("error", "That isn't a zip", `${file.name} isn't a .zip file. To scan a project, drop its zip or its whole folder.`);
    showNote([], "For a repo link, use the command line: uvx dontrun followed by the link.", true);
    return;
  }
  lastPicker = chooseZip;
  run({ name: file.name, file });
}

// files is a list of { path, file }, with paths relative to the folder.
function scanFolder(name, files) {
  clearResult();
  $("zip-name").textContent = name;
  if (!files.length) {
    setState("error", "That folder is empty", `${name} has no files in it to scan.`);
    showNote([], "Pick the project's top folder, the one that holds its files.", true);
    return;
  }
  lastPicker = chooseFolder;
  run({ name, files });
}

// Files from a folder picker carry paths that start with the folder's name.
function scanPicked(list) {
  const name = list[0].webkitRelativePath.split("/")[0];
  const files = Array.from(list, (file) => ({
    path: file.webkitRelativePath.slice(name.length + 1),
    file,
  }));
  scanFolder(name, files);
}

// A dropped folder arrives as an entry to walk. readEntries returns
// children in batches and an empty batch at the end.
async function walkFolder(dir, found) {
  const files = [];
  const pending = [[dir, ""]];
  while (pending.length && files.length <= MAX_FOLDER_FILES) {
    const [folder, prefix] = pending.pop();
    const reader = folder.createReader();
    for (;;) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (!batch.length) break;
      for (const entry of batch) {
        if (entry.isDirectory) {
          pending.push([entry, `${prefix}${entry.name}/`]);
        } else if (entry.isFile) {
          const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
          files.push({ path: prefix + entry.name, file });
          found(files.length);
        }
      }
    }
  }
  return files;
}

// A folder from showDirectoryPicker arrives as a handle to walk.
async function walkHandle(dir, found) {
  const files = [];
  const pending = [[dir, ""]];
  while (pending.length && files.length <= MAX_FOLDER_FILES) {
    const [folder, prefix] = pending.pop();
    for await (const handle of folder.values()) {
      if (handle.kind === "directory") {
        pending.push([handle, `${prefix}${handle.name}/`]);
      } else {
        files.push({ path: prefix + handle.name, file: await handle.getFile() });
        found(files.length);
      }
    }
  }
  return files;
}

// Chrome and Edge have showDirectoryPicker, whose prompt asks to let the
// page view the folder. The folder input works everywhere, but Chrome's
// prompt for it calls picking the folder an upload.
async function chooseFolder() {
  if (!window.showDirectoryPicker) {
    folderInput.click();
    return;
  }
  let dir;
  try {
    dir = await window.showDirectoryPicker({ id: "project", mode: "read" });
  } catch (err) {
    // Closing the picker is an AbortError. Anything else is a refusal.
    if (err.name !== "AbortError") {
      clearResult();
      setState("error", "The folder couldn't be opened", `Your browser refused it: ${err.message}`);
      showNote([], "Pick the project's own folder, or zip it and scan the zip.", true);
    }
    return;
  }
  app.scrollIntoView({ behavior: scrollMode(), block: "start" });
  readFolder(dir.name, (found) => walkHandle(dir, found));
}

// Thrown inside a folder listing when the person presses Stop.
class Stopped extends Error {}

async function readFolder(name, walk) {
  clearResult();
  $("zip-name").textContent = name;
  $("again").hidden = true;
  setState("scanning", `Reading ${name}`, "Listing the files in the folder.");
  const id = ++walkId;
  const found = (n) => {
    if (id !== walkId) throw new Stopped();
    if (n % 250 === 0) verdictDetail.textContent = `Found ${plural(n, "file", "files")} so far.`;
  };
  let files;
  try {
    files = await walk(found);
  } catch (err) {
    if (err instanceof Stopped) return;
    setState("error", "The folder couldn't be read", `Your browser refused to list ${name}: ${err}`);
    showNote([], "Zip the folder and scan the zip instead.", true);
    return;
  }
  if (id !== walkId) return;
  scanFolder(name, files);
}

function scanSample() {
  clearResult();
  $("zip-name").textContent = "sample-take-home.zip";
  run({ name: "sample-take-home.zip", sample: true });
}

function show(doc) {
  $("again").hidden = false;
  if (doc.error === "unreadable") {
    setState("error", "That zip couldn't be read", "Your browser refused to read it. That happens when the file changes after you pick it.");
    showNote([], "Pick the zip again to scan it.", true);
    return;
  }
  if (doc.error === "not-a-zip") {
    setState("error", "That zip can't be read", "The file is damaged or isn't really a zip. Don't open it.");
    showNote([], "If you expected a project, ask the sender for a new copy, or scan another zip.", true);
    return;
  }
  result = doc;
  const critical = doc.summary.critical;
  const warnings = doc.summary.warning;
  // A finding only on old tags is listed but counts as a warning at most.
  const counted = doc.findings.filter((f) => !f.old_tags);
  const countedCritical = counted.filter((f) => f.severity === "critical").length;
  const countedWarnings = counted.length - countedCritical;
  const old = doc.findings.length - counted.length;
  const oldNote = old
    ? ` ${plural(old, "finding is", "findings are")} only on old tags, which a branch checkout doesn't bring in.`
    : "";
  $("next").hidden = doc.verdict !== "critical";
  if (doc.verdict === "critical") {
    setState(
      "critical",
      "Don't open this project",
      `${plural(countedCritical, "critical finding", "critical findings")}` +
        (countedWarnings ? ` and ${plural(countedWarnings, "warning", "warnings")}` : "") +
        ". Don't open, install, test or commit until you've read each one." +
        oldNote,
    );
  } else if (doc.verdict === "warning") {
    const lead = countedWarnings
      ? `${plural(countedWarnings, "warning", "warnings")}, nothing critical. Each one names what would run and when.`
      : "Nothing critical outside old tags.";
    setState("warning", "Read the warnings first", lead + oldNote);
  } else {
    setState("clear", "No findings", "Nothing in it runs when you open, install or build it.");
    const checked = [
      "Every file, including fonts, images and minified code",
      "Git hooks and settings, editor tasks and AI agent settings",
      "Install and build scripts, and known npm malware",
    ];
    if (doc.refs_scanned.length) {
      checked.push(`${plural(doc.refs_scanned.length, "git branch or tag", "git branches and tags")}, without checking them out`);
    }
    showNote(
      checked,
      "No findings isn't proof that the project is safe. dontrun doesn't check code that runs only when you start the app, so open a project from a stranger in a container or a virtual machine.",
      false,
    );
  }
  // Errno 29 is EIO, which worker.js raises when the browser refuses to read
  // a file, usually because it changed on disk after it was picked.
  const changed = doc.findings.filter((f) => f.rule_id === "unreadable" && f.message.includes("[Errno 29]")).length;
  if (changed) {
    verdictDetail.textContent += ` ${plural(changed, "file", "files")} changed after you picked ${doc.target} and couldn't be read. Pick it again to scan them.`;
  }
  document.querySelector('[data-count="all"]').textContent = String(doc.findings.length);
  document.querySelector('[data-count="critical"]').textContent = String(critical);
  document.querySelector('[data-count="warning"]').textContent = String(warnings);
  $("refs-note").textContent = doc.refs_scanned.length
    ? `Also scanned ${plural(doc.refs_scanned.length, "git branch or tag", "git branches and tags")} without checking them out.`
    : "";
  filter = "all";
  selected = 0;
  renderRows(true);
}

function showNote(items, text, chooseAgain) {
  const parts = [];
  if (items.length) {
    const ul = el("ul");
    ul.append(
      ...items.map((item) => {
        const li = el("li");
        li.append(sevIcon("clear"), el("span", null, item));
        return li;
      }),
    );
    parts.push(el("p", "note-lead", "dontrun checked:"), ul);
  }
  parts.push(el("p", null, text));
  if (chooseAgain) {
    $("again").hidden = true;
    const zip = el("button", "button primary", "Choose a zip");
    zip.type = "button";
    zip.addEventListener("click", () => input.click());
    const folder = el("button", "button", "Choose a folder");
    folder.type = "button";
    folder.hidden = !canPickFolders;
    folder.addEventListener("click", chooseFolder);
    const actions = el("div", "actions");
    actions.append(zip, folder);
    parts.push(actions);
  }
  note.replaceChildren(...parts);
  note.hidden = false;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function sevIcon(severity) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", `sev is-${severity}`);
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", `#sev-${severity}`);
  svg.append(use);
  return svg;
}

function where(f) {
  return f.line ? `${f.path}:${f.line}` : f.path;
}

function visible() {
  if (!result) return [];
  return result.findings.filter((f) => filter === "all" || f.severity === filter);
}

function renderRows(reveal) {
  for (const button of document.querySelectorAll("[data-filter]")) {
    button.setAttribute("aria-pressed", String(button.dataset.filter === filter));
  }
  const list = visible();
  rows.classList.toggle("revealing", Boolean(reveal));
  rows.replaceChildren(
    ...list.map((f, i) => {
      const li = el("li");
      li.style.setProperty("--i", String(i));
      const button = el("button");
      button.type = "button";
      button.dataset.index = String(i);
      button.setAttribute("aria-current", String(i === selected));
      button.append(sevIcon(f.severity), el("span", "row-message", f.message), el("span", "row-where", where(f)));
      li.append(button);
      return li;
    }),
  );
  renderDetail();
  updateMore();
}

// The rows slide in by a few pixels, so measure again once they settle.
function updateMore() {
  rows.classList.toggle("more", rows.scrollHeight - rows.scrollTop - rows.clientHeight > 8);
}
rows.addEventListener("scroll", updateMore, { passive: true });
rows.addEventListener("animationend", updateMore);
addEventListener("resize", updateMore);

// Rule text marks code with backticks, as in docs/rules.md.
function withCode(text) {
  return text.split("`").map((part, i) => (i % 2 ? el("code", null, part) : document.createTextNode(part)));
}

function renderDetail() {
  const f = visible()[selected];
  detailEmpty.hidden = Boolean(f);
  detailBody.hidden = !f;
  if (!f) return;
  const rule = result.rules[f.rule_id];
  const parts = [el("h3", null, f.message), el("p", "detail-where", where(f))];
  if (f.snippet) {
    const pre = el("pre", "snippet");
    pre.append(el("code", null, f.snippet));
    parts.push(pre);
  }
  const dl = el("dl");
  const add = (term, node) => dl.append(el("dt", null, term), node);
  if (f.refs.length) {
    const shown = f.refs.slice(0, 5).join(", ") + (f.refs.length > 5 ? ` and ${f.refs.length - 5} more` : "");
    if (f.old_tags) {
      add("Only on old tags", el("dd", null, `${shown}. These tags are earlier commits of the default branch, so checking out a branch doesn't bring this in. It doesn't count toward the verdict.`));
    } else {
      add("Only on", el("dd", null, `${shown}. Checking it out brings this in.`));
    }
  }
  if (rule) {
    const fix = el("dd", "fix");
    fix.append(...withCode(rule.fix));
    add("What to do", fix);
    const why = el("dd");
    why.append(...withCode(rule.why));
    add("Why it matters", why);
  }
  add("Rule", el("dd", "rule-id", f.rule_id));
  parts.push(dl);
  detailBody.replaceChildren(...parts);
}

function select(index, focus) {
  const count = visible().length;
  if (!count) return;
  selected = Math.max(0, Math.min(count - 1, index));
  for (const button of rows.querySelectorAll("button")) {
    const on = Number(button.dataset.index) === selected;
    button.setAttribute("aria-current", String(on));
    if (on && focus) button.focus();
  }
  renderDetail();
}

rows.addEventListener("click", (e) => {
  const button = e.target.closest("button[data-index]");
  if (!button) return;
  select(Number(button.dataset.index), false);
  // On narrow screens the detail sits below the queue.
  if (matchMedia("(max-width: 68rem)").matches) {
    $("detail").scrollIntoView({ behavior: scrollMode(), block: "start" });
  }
});

rows.addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown" || e.key === "j") select(selected + 1, true);
  else if (e.key === "ArrowUp" || e.key === "k") select(selected - 1, true);
  else return;
  e.preventDefault();
});

$("filters").addEventListener("click", (e) => {
  const button = e.target.closest("[data-filter]");
  if (!button || !result) return;
  filter = button.dataset.filter;
  selected = 0;
  renderRows(false);
});

// Phones can't drop files or pick folders, so the drop zone only offers a zip.
if (!canPickFolders) $("drop-title").textContent = "Choose a zip to scan";

for (const button of document.querySelectorAll("[data-choose]")) {
  button.addEventListener("click", () => input.click());
}
$("again").addEventListener("click", () => lastPicker());
$("stop").addEventListener("click", stop);
for (const button of document.querySelectorAll("[data-choose-folder]")) {
  button.hidden = !canPickFolders;
  button.addEventListener("click", chooseFolder);
}
for (const button of document.querySelectorAll("[data-sample]")) {
  button.addEventListener("click", () => {
    scanSample();
    app.scrollIntoView({ behavior: scrollMode(), block: "start" });
  });
}

input.addEventListener("change", () => {
  if (input.files.length) {
    scanFile(input.files[0]);
    app.scrollIntoView({ behavior: scrollMode(), block: "start" });
  }
  input.value = "";
});

folderInput.addEventListener("change", () => {
  if (folderInput.files.length) {
    scanPicked(folderInput.files);
    app.scrollIntoView({ behavior: scrollMode(), block: "start" });
  }
  folderInput.value = "";
});

// Drops work anywhere on the page, so a near miss doesn't open the zip in
// the browser instead. A dropped folder has to be read as an entry during
// the drop event, before the browser takes the list away.
let dragDepth = 0;
addEventListener("dragenter", (e) => {
  if (!e.dataTransfer.types.includes("Files")) return;
  dragDepth++;
  app.classList.add("dragging");
});
addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) app.classList.remove("dragging");
});
addEventListener("dragover", (e) => e.preventDefault());
addEventListener("drop", (e) => {
  e.preventDefault();
  dragDepth = 0;
  app.classList.remove("dragging");
  const entry = e.dataTransfer.items[0]?.webkitGetAsEntry?.();
  if (entry?.isDirectory) {
    readFolder(entry.name, (found) => walkFolder(entry, found));
    return;
  }
  const file = e.dataTransfer.files[0];
  if (file) scanFile(file);
});
