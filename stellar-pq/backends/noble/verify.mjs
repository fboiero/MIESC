// Verification helper for @noble/post-quantum, driven by cap87.backends.
// Same line protocol as backends/circl/main.go.
import { createInterface } from 'node:readline';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';

const impl = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };
const unhex = (s) => (s === '-' ? new Uint8Array(0) : Uint8Array.from(Buffer.from(s, 'hex')));

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const f = line.trim().split(' ');
  if (f[0] === 'slh-keygen' || f[0] === 'slh-sign' || f[0] === 'slh-verify') {
    // slh-keygen <set> <seed>             -> "<pk> <sk>" in hex
    // slh-sign   <set> <sk> <msg> <ctx>   -> deterministic signature in hex, or ERR
    // slh-verify <set> <pk> <msg> <sig> <ctx> -> 1 / 0
    let answer = f[0] === 'slh-verify' ? '0' : 'ERR';
    try {
      const impl = slh['slh_dsa_' + f[1]];
      if (f[0] === 'slh-keygen') {
        const k = impl.keygen(unhex(f[2]));
        answer = Buffer.from(k.publicKey).toString('hex') + ' ' + Buffer.from(k.secretKey).toString('hex');
      } else if (f[0] === 'slh-sign') {
        const sig = impl.sign(unhex(f[3]), unhex(f[2]), { context: unhex(f[4]), extraEntropy: false });
        answer = Buffer.from(sig).toString('hex');
      } else {
        answer = impl.verify(unhex(f[4]), unhex(f[3]), unhex(f[2]), { context: unhex(f[5]) }) === true ? '1' : '0';
      }
    } catch {
      // keep the refusal answer
    }
    process.stdout.write(answer + '\n');
    return;
  }
  if (f[0] === 'sign') {
    // sign <level> <seed|sk> <key> <msg> <ctx> -> deterministic signature in hex, or ERR
    let answer = 'ERR';
    try {
      const [, level, kind, key, msg, ctx] = f;
      const sk = kind === 'seed' ? impl[level].keygen(unhex(key)).secretKey : unhex(key);
      const sig = impl[level].sign(unhex(msg), sk, { context: unhex(ctx), extraEntropy: false });
      answer = Buffer.from(sig).toString('hex');
    } catch {
      answer = 'ERR';
    }
    process.stdout.write(answer + '\n');
    return;
  }
  let ok = false;
  try {
    const [level, pk, msg, sig, ctx] = f;
    ok = impl[level].verify(unhex(sig), unhex(msg), unhex(pk), { context: unhex(ctx) }) === true;
  } catch {
    ok = false;
  }
  process.stdout.write(ok ? '1\n' : '0\n');
});
