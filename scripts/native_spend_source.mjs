#!/usr/bin/env node
import { hash256, limits } from '@bendbsv/core/consumer';
import { create1SatStackPeer } from '../src/adapters/peer_1sat_stack.mjs';
import { buildMinedAtomicBeef } from '../src/runtime/atomic_beef.mjs';
import { reverseHex } from '../src/adapters/net_http.mjs';

async function readOutpoints() {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 512 * 76) throw new Error('Too many native wallet outpoints.');
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('ascii').trimEnd();
  return text ? text.split('\n').map((line) => {
    const match = /^([0-9a-f]{64})\.(0|[1-9][0-9]{0,9})$/.exec(line);
    if (!match || Number(match[2]) > 0xffffffff) throw new Error('Invalid native wallet outpoint.');
    return { txidHex: reverseHex(match[1]), vout: Number(match[2]) };
  }) : [];
}

async function receipt(proofSource, txidHex) {
  const path = await proofSource.getMerklePath(txidHex);
  if (!path?.bumpBytes?.length) return null;
  const rawTx = await proofSource.getRawTx(txidHex);
  if (!rawTx?.length) throw new Error('The peer did not return the proved spend transaction.');
  const hash = hash256(rawTx);
  if (hash.status !== 'ok' || Buffer.from(hash.digest).toString('hex') !== txidHex) {
    throw new Error('The proved spend transaction differs from the reported TXID.');
  }
  const body = buildMinedAtomicBeef({ txid: hash.digest, rawTx, bumpBytes: path.bumpBytes });
  if (body.length > limits.receiptBytes) throw new Error('The proved spend exceeds the receipt limit.');
  const length = Buffer.alloc(4);
  length.writeUInt32LE(body.length);
  return [length, body];
}

async function main() {
  const outpoints = await readOutpoints();
  if (!outpoints.length) return;
  const baseUrl = process.env.BENDBSV_1SAT_URL;
  if (!baseUrl) throw new Error('Set BENDBSV_1SAT_URL to the configured 1sat-stack base URL.');
  const { chainIndexer, proofSource } = create1SatStackPeer({ baseUrl, apiKey: process.env.BENDBSV_1SAT_API_KEY ?? null });
  const spendIds = new Set();
  for (let start = 0; start < outpoints.length; start += 64) {
    const reports = await chainIndexer.getSpends(outpoints.slice(start, start + 64));
    for (const report of reports) if (report.spent) spendIds.add(report.spendingTxidHex);
  }
  const ids = [...spendIds];
  let size = 0;
  const frames = [];
  for (let start = 0; start < ids.length; start += 4) {
    const results = await Promise.all(ids.slice(start, start + 4).map((id) => receipt(proofSource, id)));
    for (const frame of results) {
      if (!frame) continue;
      size += frame[0].length + frame[1].length;
      if (size > 512 * 1024) throw new Error('The native spend response is too large.');
      frames.push(...frame);
    }
  }
  process.stdout.write(Buffer.concat(frames));
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
