// The MQOM v2.1 key recovery from github.com/akshxnsh/Breaking-mqom-using-CPA, demo/live_recovery_demo.py,
// ported from Python to JavaScript so it runs in the page. Same model, same maths, same settings.
// It is a simulation: the "power readings" are generated here, never measured on a chip.
const MQOM = (() => {
  const N = 48, PRE = 16, M = 48, MHAT = 24;
  const SIGMA = 2, SIG_SUFFIX = 300, SIG_PREFIX = 100, ZERO_FLAG = 0.30;

  // GF(256) with the AES polynomial 0x11B, generator 3
  const EXP = new Uint8Array(512), LOG = new Uint8Array(256), HW = new Uint8Array(256), MUL = new Uint8Array(65536);
  for (let i = 0, x = 1; i < 255; i++) { EXP[i] = EXP[i + 255] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 128 ? 0x11B : 0); }
  for (let i = 1; i < 256; i++) HW[i] = HW[i >> 1] + (i & 1);
  for (let a = 1; a < 256; a++) for (let b = 1; b < 256; b++) MUL[a << 8 | b] = EXP[LOG[a] + LOG[b]];
  const mul = (a, b) => MUL[a << 8 | b];

  const bytes = n => { const o = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(o.subarray(i, i + 65536)); return o; };
  const gauss = s => s * Math.sqrt(-2 * Math.log(1 - Math.random())) * Math.cos(2 * Math.PI * Math.random());

  // Pearson correlation of the readings with each of the 256 guesses
  function correlate(readings, predict) {
    const n = readings.length, out = new Float64Array(256);
    let mean = 0; for (const v of readings) mean += v / n;
    let ll = 0; for (const v of readings) ll += (v - mean) ** 2;
    for (let g = 0; g < 256; g++) {
      let s = 0, ss = 0, sl = 0;
      for (let i = 0; i < n; i++) { const p = predict(g, i); s += p; ss += p * p; sl += p * (readings[i] - mean); }
      out[g] = sl / (Math.sqrt((ss - s * s / n) * ll) + 1e-12);
    }
    return out;
  }
  const argmax = a => a.reduce((b, v, i) => v > a[b] ? i : b, 0);

  // Attack 1, bytes 16 to 47: public delta = x XOR acc, reading = HW(acc) + noise
  function suffixByte(x) {
    const acc = bytes(SIG_SUFFIX), delta = acc.map(v => v ^ x), leak = Float64Array.from(acc, v => HW[v] + gauss(SIGMA));
    return { delta, leak, corr: correlate(leak, (g, i) => HW[g ^ delta[i]]) };
  }
  // Attack 2, bytes 0 to 15: reading = HW(x * public multiplier) + noise averaged over the signatures
  function prefixByte(x, j) {
    const a = bytes(MHAT * (N - j) * 2), leak = Float64Array.from(a, v => HW[mul(x, v)] + gauss(SIGMA / Math.sqrt(SIG_PREFIX)));
    return { a, leak, corr: correlate(leak, (g, i) => HW[mul(g, a[i])]).map(Math.abs) };
  }

  // Public equations y_i = x^T A_i x + b_i^T x
  function equation(A, b, x, i) {
    let y = 0, k = i * N * N;
    for (let r = 0; r < N; r++) { for (let c = r; c < N; c++) y ^= mul(A[k + r * N + c], mul(x[r], x[c])); y ^= mul(b[i * N + r], x[r]); }
    return y;
  }
  const passed = (A, b, y, x) => { let n = 0; for (let i = 0; i < M; i++) n += equation(A, b, x, i) === y[i]; return n; };
  const verify = (A, b, y, x) => { for (let i = 0; i < M; i++) if (equation(A, b, x, i) !== y[i]) return false; return true; };

  const hx = v => '0x' + v.toString(16).toUpperCase().padStart(2, '0');

  // Yields what the script prints. `byte` and `value` say which key byte a line has just recovered.
  function* attack() {
    let x; do x = bytes(N); while (!x.subarray(0, PRE).includes(0)); // like the script: a fresh key with one awkward zero byte
    const got = new Uint8Array(N), unknown = [];
    yield { t: 'MQOM v2.1: full secret key recovery via CPA (simulation)', head: 1 };
    yield { t: `Made a new secret key: ${N} random bytes. The attack never sees it.` };

    yield { t: 'Attack 1 of 2: bytes 16 to 47', head: 1 };
    yield { t: `Simulating ${SIG_SUFFIX} signatures. Leak: Hamming weight + noise (sigma ${SIGMA}).` };
    let tie = false;
    for (let k = PRE; k < N; k++) {
      const { corr } = suffixByte(x[k]), best = argmax(corr), twin = best ^ 255; got[k] = best;
      if (!tie) { tie = true;
        yield { t: `byte ${k}: tie, ${hx(best)} or its mirror ${hx(twin)}` };
        yield { t: `  signed correlation: ${corr[best].toFixed(4)} against ${corr[twin].toFixed(4)}` }; }
      yield { t: `byte ${k}: ${hx(best)}  corr ${corr[best].toFixed(2)}  ${best === x[k] ? 'ok' : 'WRONG'}`, byte: k, value: best };
    }

    yield { t: 'Attack 2 of 2: bytes 0 to 15', head: 1 };
    yield { t: `Simulating ${SIG_PREFIX} signatures, many public multiplies per byte.` };
    for (let j = 0; j < PRE; j++) {
      const { corr } = prefixByte(x[j], j), best = argmax(corr);
      if (corr[best] < ZERO_FLAG) { unknown.push(j); yield { t: `byte ${j}: no clear winner (corr ${corr[best].toFixed(2)}), so probably 0x00. Checking later.` }; }
      else { got[j] = best; yield { t: `byte ${j}: ${hx(best)}  corr ${corr[best].toFixed(2)}  ${best === x[j] ? 'ok' : 'WRONG'}`, byte: j, value: best }; }
    }

    yield { t: 'Checking against the public equations', head: 1 };
    const A = bytes(M * N * N), b = bytes(M * N), y = new Uint8Array(M); for (let i = 0; i < M; i++) y[i] = equation(A, b, x, i);
    let found = null;
    search: for (const flip of [0, 255]) for (let f = 0; f < 256 ** Math.min(unknown.length, 2); f++) {
      const c = got.map((v, i) => i < PRE ? v : v ^ flip); unknown.forEach((u, i) => c[u] = f >> 8 * i & 255);
      if (verify(A, b, y, c)) { found = c; break search; }
    }
    if (found) for (const u of unknown) yield { t: `byte ${u}: ${hx(found[u])}  filled in by the equations`, byte: u, value: found[u] };
    yield { t: `Equations passed: ${passed(A, b, y, found || got)} of ${M}` };
    const ok = !!found && found.every((v, i) => v === x[i]);
    yield { t: ok ? `Recovered key equals the secret key. All ${N} bytes.` : 'This run did not recover the full key.', head: 1, end: 1, ok };
  }
  return { attack, suffixByte, prefixByte, equation, bytes, N, M };
})();
if (typeof module !== 'undefined') module.exports = MQOM;
