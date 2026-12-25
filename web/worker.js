// Runs dontrun in Pyodide, off the page's main thread. Everything it loads
// comes from this site: build_web.py copies Pyodide and the wheels next to it.
import { loadPyodide } from "./pyodide/pyodide.mjs";

// Requests this worker makes after the scanner is ready. The page's Offline
// lamp adds them to its own count, so a fetch from either side shows up.
// The browser delivers entries in batches, so each one is judged by when
// its request started, not by when it arrives here.
let readyAt = Infinity;
new PerformanceObserver((list) => {
  const count = list.getEntries().filter((e) => e.startTime >= readyAt).length;
  if (count) postMessage({ type: "requests", count });
}).observe({ type: "resource" });

// The browser refuses to read a picked file that changed on disk after it
// was picked. WORKERFS lets that error out as a JavaScript exception, which
// Pyodide treats as fatal: the scan fails and every scan after it too. As an
// EIO error, Python sees an OSError instead, which dontrun reports as a file
// it couldn't read.
const EIO = 29;

function readErrorsAsEIO(FS) {
  const ops = FS.filesystems.WORKERFS.stream_ops;
  const read = ops.read;
  ops.read = function (...args) {
    try {
      return read.apply(this, args);
    } catch (err) {
      if (err instanceof FS.ErrnoError) throw err;
      throw new FS.ErrnoError(EIO);
    }
  };
}

async function start() {
  const pyodide = await loadPyodide({ indexURL: new URL("./pyodide/", import.meta.url).href });
  readErrorsAsEIO(pyodide.FS);
  const manifest = await (await fetch("./wheels/manifest.json")).json();
  for (const name of manifest.wheels) {
    const bytes = new Uint8Array(await (await fetch(`./wheels/${name}`)).arrayBuffer());
    pyodide.FS.writeFile(`/tmp/${name}`, bytes);
  }
  // Wheels are zips. Unpacking them into site-packages is all pip would do
  // for these pure Python wheels, and it needs no network.
  pyodide.globals.set("wheel_names", manifest.wheels);
  pyodide.runPython(`
import site, zipfile
for name in wheel_names:
    with zipfile.ZipFile("/tmp/" + name) as whl:
        whl.extractall(site.getsitepackages()[0])
`);
  pyodide.FS.writeFile("/tmp/dontrun_web.py", await (await fetch("./scan.py")).text());
  pyodide.runPython("import sys; sys.path.insert(0, '/tmp')");
  return { pyodide, scan: pyodide.pyimport("dontrun_web") };
}

const bridge = start();

bridge.then(
  ({ scan }) => {
    readyAt = performance.now();
    postMessage({ type: "ready", version: scan.version() });
  },
  (err) => postMessage({ type: "failed", message: String(err) }),
);

// A zip or a folder is mounted with WORKERFS, which reads from the
// browser's File objects only the bytes dontrun asks for, so neither is
// copied into memory first. The mount is read-only. blobs is a list of
// { name, data }, with a name relative to the mount.
function withMount(pyodide, id, blobs, scan) {
  const mount = `/scan/${id}`;
  pyodide.FS.mkdirTree(mount);
  pyodide.FS.mount(pyodide.FS.filesystems.WORKERFS, { blobs }, mount);
  try {
    return scan(mount);
  } finally {
    pyodide.FS.unmount(mount);
    pyodide.FS.rmdir(mount);
  }
}

onmessage = async ({ data }) => {
  const { pyodide, scan } = await bridge;
  // Python calls this before each git branch or tag it scans.
  const progress = (number, total) => postMessage({ type: "progress", id: data.id, number, total });
  try {
    let raw;
    if (data.sample) {
      raw = scan.sample();
    } else if (data.files) {
      const blobs = data.files.map(({ path, file }) => ({ name: path, data: file }));
      raw = withMount(pyodide, data.id, blobs, (mount) => scan.scan_folder(mount, data.name, progress));
    } else {
      const blobs = [{ name: "project.zip", data: data.file }];
      raw = withMount(pyodide, data.id, blobs, (mount) => scan.scan(`${mount}/project.zip`, data.name, progress));
    }
    postMessage({ type: "result", id: data.id, result: JSON.parse(raw) });
  } catch (err) {
    postMessage({ type: "error", id: data.id, message: String(err) });
  }
};
