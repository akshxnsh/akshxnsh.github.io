// Runs demo/live_recovery_demo.py from the Breaking-mqom-using-CPA repository, unmodified, in Pyodide (Python for browsers).
const FILES = ['gf256.py', 'candidate_c/model_c.py', 'candidate_b/model_b.py', 'assembly/mq_system.py', 'assembly/assemble.py', 'demo/live_recovery_demo.py'];
const NUMPY = 'numpy-2.6.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl';
const HERE = new URL('python/', import.meta.url).href, CDN = 'https://cdn.jsdelivr.net/pyodide/v314.0.8/full/';
let ready;
async function load() {
  const say = text => postMessage({ status: text });
  say('Loading Python. About 19 MB, first time only.');
  let py, local = true;
  try { py = await (await import(HERE + 'pyodide.mjs')).loadPyodide({ indexURL: HERE }); }
  catch { local = false; py = await (await import(CDN + 'pyodide.mjs')).loadPyodide({ indexURL: CDN }); }
  say('Loading NumPy.');
  await py.loadPackage(local ? HERE + NUMPY : 'numpy', { messageCallback() {} });
  for (const f of FILES) {
    const r = await fetch(new URL('mqom/' + f, import.meta.url)); if (!r.ok) throw Error(f + ' did not load');
    py.FS.mkdirTree('/mqom/' + f.split('/').slice(0, -1).join('/')); py.FS.writeFile('/mqom/' + f, new Uint8Array(await r.arrayBuffer()));
  }
  return py;
}
onmessage = async () => {
  try {
    const py = await (ready ??= load()), lines = [];
    postMessage({ status: 'Running demo/live_recovery_demo.py' });
    py.setStdout({ batched: s => lines.push(s) });
    py.runPython("import sys, runpy\nsys.argv = ['live_recovery_demo.py']\nrunpy.run_path('/mqom/demo/live_recovery_demo.py', run_name='__main__')");
    postMessage({ lines });
  } catch (e) { ready = undefined; postMessage({ error: String(e.message || e).slice(-300) }); }
};
