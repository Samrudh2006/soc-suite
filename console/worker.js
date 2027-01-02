/* One Pyodide instance, three engines.
 *
 * The page's claim is that all three tools run here, in this tab, with nothing
 * uploaded. That only holds if the runtime is loaded once: three Pyodide
 * instances would be three ~10 MB downloads and three interpreters competing
 * for one thread, and nobody waits for that. So this worker owns a single
 * interpreter, installs each engine into its own directory on first use, and
 * keeps them side by side.
 */
/* A COUPLING TO ANOTHER PROJECT'S INTERNAL LAYOUT, recorded rather than changed (2027-01-02).
 *
 * The three engine blocks below import module paths that belong to repositories this one does not
 * own: phishscope.report.render_text, phishscope.files, loghawk.parsers.parse_file,
 * loghawk.rules.load_rules, loghawk.engine.Engine. A path is an internal detail of the engine, so
 * any refactor upstream breaks this console silently - the page still renders, the queue is
 * precomputed, and the only sign is that a control does nothing. Measured twice on 2027-01-02:
 * PhishScope at a886075 has no docs/engine/report.py and nothing that defines render_text (its
 * __init__ exports Analysis, analyze_bytes, analyze_file, and Analysis carries to_dict() and
 * top_reasons()), and loghawk's bundle at 36db0ef no longer carries loghawk/parsers.py, which this
 * worker imports.
 *
 * What would survive a refactor is the surface each engine already declares in its own __init__.
 * Neither console pin has been moved over the change: the hub keeps serving the engines it was
 * driven against, which is worth more than serving a newer engine nobody has driven. Changing
 * these imports is a deliberate change with a browser drive behind it, not a path swap.
 */
const PYODIDE_VERSION = "v0.28.0";
const BASE = `https://cdn.jsdelivr.net/pyodide/${PYODIDE_VERSION}/full/`;

let pyodide = null;
// Relative URLs in a worker resolve against the worker's own script, not the
// page, so the engine paths are anchored here once: engines/ sits beside this
// file under console/.
const ENGINES = new URL("engines/", self.location).href;

// The manifest build_console.py writes is the list of record: which engine files exist
// and what each one's sha256 is. The worker reads it for both, because the two things
// it must never do are run a shorter list than the pin has (that broke the PhishScope
// tab for four minutes on 2026-12-27) and serve a cached copy of an engine that has
// since been re-pinned. GitHub Pages sends max-age=600 on every asset here, so a
// returning visitor can hold yesterday's engine; a content digest in the query string
// makes a re-pin a new URL, which no cache can answer from the old one.
let MANIFEST = null;
async function engineManifest() {
  if (!MANIFEST) {
    const res = await fetch(ENGINES + "manifest.json", { cache: "no-cache" });
    if (!res.ok) throw new Error("manifest.json answered " + res.status);
    MANIFEST = await res.json();
  }
  return MANIFEST;
}

async function versionFor(relative) {
  const manifest = await engineManifest();
  for (const entry of Object.values(manifest)) {
    for (const file of entry.files || []) {
      if (file.path === relative) return (file.sha256 || "").slice(0, 12) || null;
    }
  }
  return null;
}

async function phishscopeFiles() {
  const manifest = await engineManifest();
  const entry = (manifest.phishscope && manifest.phishscope.files) || [];
  if (!entry.some((f) => f.path.endsWith("analyzer.py"))) {
    throw new Error("manifest.json lists no phishscope engine files");
  }
  return entry.map((f) => ({ name: f.path.split("/").pop(), version: (f.sha256 || "").slice(0, 12) || null }));
}
const installed = new Set();
let runSeq = 0;

const status = (text) => postMessage({ type: "status", text });
// Pyodide raises objects, and String(anObject) is "[object Object]" - which
// tells the person looking at the page nothing at all.
const fail = (error) => postMessage({
  type: "error",
  error: (error && (error.message || error.toString())) || JSON.stringify(error) || String(error),
});

async function fetchBytes(url, version) {
  if (version) url += (url.includes("?") ? "&" : "?") + "v=" + version;
  const res = await fetch(url, { cache: "force-cache" });
  if (!res.ok) throw new Error(`${url} answered ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

async function install(tool) {
  if (installed.has(tool)) return;
  if (tool === "loghawk") {
    status("unpacking LogHawk");
    const bundle = JSON.parse(new TextDecoder().decode(await fetchBytes(ENGINES + "loghawk/engine-bundle.json", await versionFor("loghawk/engine-bundle.json"))));
    pyodide.FS.mkdirTree("/lh");
    for (const [path, text] of Object.entries(bundle.files || bundle)) {
      const full = "/lh/" + path;
      const dir = full.slice(0, full.lastIndexOf("/"));
      pyodide.FS.mkdirTree(dir);
      pyodide.FS.writeFile(full, text);
    }
    pyodide.runPython(`
import sys
sys.path.insert(0, "/lh")
def hub_loghawk(text, filename):
    import json
    from loghawk.parsers import parse_file
    from loghawk.rules import load_rules
    from loghawk.engine import Engine
    path = "/tmp/" + (filename or "upload.log")
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)
    rules = load_rules(["/lh/rules"])
    engine = Engine(rules)
    for event in parse_file(path, fmt="auto"):
        engine.process(event)
    result = engine.run([])
    from loghawk import explain
    # The explanation is built here, from the same objects the table is built from,
    # so the page cannot show a reason the scorer did not produce.
    explanations = [explain.explain_incident(i) for i in result.incidents[:3]]
    separator = chr(10) + chr(10)
    return json.dumps({
        "stats": result.stats(),
        "alerts": [a.to_dict() for a in result.alerts],
        "incidents": [i.to_dict() for i in result.incidents],
        "rules": len(rules),
        "explain": separator.join(explanations),
    }, default=str)
`);
  } else if (tool === "beaconhunter") {
    status("unpacking BeaconHunter");
    const zip = await fetchBytes(ENGINES + "beaconhunter/beaconhunter.zip", await versionFor("beaconhunter/beaconhunter.zip"));
    pyodide.FS.writeFile("/tmp/bh.zip", zip);
    pyodide.runPython(`
import sys, zipfile
zipfile.ZipFile('/tmp/bh.zip').extractall('/tmp/bh')
sys.path.insert(0, '/tmp/bh')
from beaconhunter import analyze
_POP = analyze.load_popular_domains('/tmp/bh/data/popular-domains-top100k.csv')
def hub_beaconhunter(buffer, filename):
    import json
    path = '/tmp/' + (filename or 'upload.pcap')
    with open(path, 'wb') as fh:
        fh.write(bytes(buffer))
    from beaconhunter import explain
    payload = analyze.analyze_capture(path, popular_domains=_POP, min_score=45.0)
    payload["explain"] = explain.explain_analysis(payload)
    return json.dumps(payload, default=str)
`);
  } else if (tool === "phishscope") {
    status("unpacking PhishScope");
    pyodide.FS.mkdirTree("/ps/phishscope");
    // This list has to name every module the pinned engine imports. It did not, and
    // the tab answered every file with "cannot import name campaign" for four
    // minutes. The manifest build_console.py writes is the list of record; this
    // reads it so the two cannot drift apart again.
    const files = await phishscopeFiles();
    for (const file of files) {
      pyodide.FS.writeFile("/ps/phishscope/" + file.name,
                           await fetchBytes(ENGINES + "phishscope/" + file.name, file.version));
    }
    pyodide.runPython(`
import sys
sys.path.insert(0, "/ps")
from phishscope.analyzer import analyze_bytes
from phishscope.report import render_text
def hub_phishscope(text, filename):
    import json
    analysis = analyze_bytes(text.encode("utf-8", "replace"))
    payload = analysis.to_dict()
    # explain.py left the shipped engine at 67080fe, and this tab answered every file with
    # "cannot import name 'explain' from 'phishscope'" until this line followed it. The engine's
    # own words are now its report renderer, which takes the analysis rather than its dict.
    payload["explain"] = render_text(analysis)
    return json.dumps(payload, default=str)
`);
  } else {
    throw new Error("unknown tool " + tool);
  }
  installed.add(tool);
}

onmessage = async (e) => {
  const m = e.data || {};
  try {
    if (m.type === "init") {
      status("downloading Pyodide");
      importScripts(BASE + "pyodide.js");
      pyodide = await loadPyodide({ indexURL: BASE });
      postMessage({ type: "ready" });
      return;
    }
    if (m.type === "run") {
      if (!pyodide) throw new Error("the runtime is not loaded yet");
      await install(m.tool);
      const t0 = Date.now();
      let out;
      if (m.tool === "beaconhunter") {
        pyodide.FS.writeFile("/tmp/upload.bin", new Uint8Array(m.buffer));
        out = await pyodide.runPythonAsync(
          `hub_beaconhunter(open('/tmp/upload.bin','rb').read(), ${JSON.stringify(m.name)})`);
      } else {
        const text = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(m.buffer));
        // The text goes into a name that belongs to this run alone. One shared name
        // broke the page for a reader who started a second file while the first was
        // still running: the earlier run's cleanup deleted the name out from under
        // the later one, and the tab answered "that did not run" with a NameError
        // instead of an analysis. A unique name cannot be deleted by anyone else.
        const slot = "_hub_text_" + (++runSeq);
        pyodide.globals.set(slot, text);
        try {
          out = await pyodide.runPythonAsync(
            `hub_${m.tool}(${slot}, ${JSON.stringify(m.name)})`);
        } finally {
          pyodide.globals.delete(slot);
        }
      }
      postMessage({ type: "result", tool: m.tool, ms: Date.now() - t0, payload: JSON.parse(out) });
      return;
    }
  } catch (err) {
    fail((err && err.message) || err);
  }
};
