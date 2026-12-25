// Searches nonces for the site gate's Argon2id proof of work. The hash is
// connguard/pow, built to pow.wasm; it exports salt() and attempt().
"use strict";
self.onmessage = async function (event) {
  var job = event.data, task = job.task;
  try {
    var bytes = await (await fetch(job.wasm)).arrayBuffer();
    var pow = (await WebAssembly.instantiate(bytes, {})).instance.exports;
    var salt = task.salt.match(/../g).map(function (hex) { return parseInt(hex, 16); });
    new Uint8Array(pow.memory.buffer, pow.salt(), salt.length).set(salt);
    for (var nonce = job.start; ; nonce += job.step) {
      if (pow.attempt(nonce, task.memory_kib, task.iterations, task.difficulty)) {
        self.postMessage({ nonce: nonce });
        return;
      }
      self.postMessage({ tried: 1 });
    }
  } catch (error) {
    self.postMessage({ error: String(error) });
  }
};
