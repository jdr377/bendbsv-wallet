#!/usr/bin/env node
// Sweep 12 R07: compiled Bend receipt fixtures for the prune/deep/unsee
// transitions. These call the real generated @bendbsv/core/wallet operations
// with matched and mismatched flag lists, funded/unfunded entries and every
// ingestion verdict. No host decision is involved here.
import assert from 'node:assert/strict';
import * as wallet from '@bendbsv/core/wallet';

const text = new TextEncoder();
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const check = (id, condition, detail = '') => {
  const line = `${condition ? 'PASS' : 'FAIL'} ${id}${detail ? ' ' + detail : ''}`;
  console.log(line);
  if (!condition) throw new Error(line);
};
const DURABLE = 2;
const FAILED = 0;
const CONFLICT = 1;
const entries = (...rows) => rows.map(([index, active, seen = []]) => ({
  index: BigInt(index), active, seen: seen.map((point) => text.encode(point)),
}));
const encode = (next, rows) => {
  const state = wallet.receiptStateBytes({ nextIndex: BigInt(next), entries: rows });
  assert.ok(state instanceof Uint8Array);
  return state;
};
const flags = (...bits) => Uint8Array.from(bits);
const activeOf = (state) => wallet.decodeReceiptState(state).entries.map((row) => row.active);
const seenOf = (state) => wallet.decodeReceiptState(state).entries.map((row) => row.seen.map((p) => Buffer.from(p).toString()));

// --- prune ---
{
  const input = encode(3, entries([0, true], [1, true], [2, true]));
  const result = wallet.receivePrune({ state: input, staleFlags: flags(1, 1, 0), fundedFlags: flags(0, 0, 0), ingestion: DURABLE });
  check('bend-prune-retires-empty-stale', result.status === 'ok' && same(activeOf(result.state), [false, false, true]),
    JSON.stringify(result.status === 'ok' ? activeOf(result.state) : result));
}
{
  const input = encode(1, entries([0, true]));
  const result = wallet.receivePrune({ state: input, staleFlags: flags(1), fundedFlags: flags(1), ingestion: DURABLE });
  check('bend-prune-keeps-funded-durable', result.status === 'ok' && same(activeOf(result.state), [true]));
}
{
  // One funded stale entry with a non-durable verdict discards the whole
  // candidate: the unrelated empty stale entry is not retired either.
  const input = encode(2, entries([0, true], [1, true]));
  for (const ingestion of [FAILED, CONFLICT]) {
    const result = wallet.receivePrune({ state: input, staleFlags: flags(1, 1), fundedFlags: flags(1, 0), ingestion });
    check(`bend-prune-funded-nondurable-discards-batch-${ingestion}`,
      result.status === 'ok' && same(activeOf(result.state), [true, true]));
  }
}
{
  const input = encode(1, entries([0, true]));
  const result = wallet.receivePrune({ state: input, staleFlags: flags(1), fundedFlags: flags(0), ingestion: FAILED });
  check('bend-prune-unfunded-nondurable-retires', result.status === 'ok' && same(activeOf(result.state), [false]));
}
{
  const input = encode(2, entries([0, true], [1, true]));
  for (const [id, stale, funded] of [
    ['stale-short', flags(1), flags(0, 0)],
    ['stale-long', flags(1, 1, 1), flags(0, 0)],
    ['funded-short', flags(1, 1), flags(0)],
    ['funded-long', flags(1, 1), flags(0, 0, 0)],
  ]) {
    const result = wallet.receivePrune({ state: input, staleFlags: stale, fundedFlags: funded, ingestion: DURABLE });
    check(`bend-prune-invalid-counts-${id}`, result.status === 'ok' && same(Uint8Array.from(result.state), Uint8Array.from(input)));
  }
}
{
  const input = encode(2, entries([0, true], [1, true]));
  const once = wallet.receivePrune({ state: input, staleFlags: flags(1, 0), fundedFlags: flags(0, 0), ingestion: DURABLE });
  const twice = wallet.receivePrune({ state: once.state, staleFlags: flags(1, 0), fundedFlags: flags(0, 0), ingestion: DURABLE });
  check('bend-prune-idempotent', once.status === 'ok' && twice.status === 'ok' &&
    same(Uint8Array.from(once.state), Uint8Array.from(twice.state)));
}

// --- deep resurrect ---
{
  const input = encode(2, entries([0, false], [1, false]));
  const result = wallet.receiveDeepResurrect({ state: input, index: 0n, funded: true, ingestion: DURABLE });
  check('bend-deep-resurrects-funded-durable', result.status === 'ok' && same(activeOf(result.state), [true, false]),
    JSON.stringify(result.status === 'ok' ? activeOf(result.state) : result));
}
{
  const input = encode(1, entries([0, false]));
  for (const ingestion of [FAILED, CONFLICT]) {
    const result = wallet.receiveDeepResurrect({ state: input, index: 0n, funded: true, ingestion });
    check(`bend-deep-funded-nondurable-stays-pruned-${ingestion}`,
      result.status === 'ok' && same(activeOf(result.state), [false]));
  }
}
{
  const input = encode(1, entries([0, false]));
  const result = wallet.receiveDeepResurrect({ state: input, index: 0n, funded: false, ingestion: DURABLE });
  check('bend-deep-unfunded-stays-pruned', result.status === 'ok' && same(activeOf(result.state), [false]));
}
{
  const input = encode(1, entries([0, true]));
  const result = wallet.receiveDeepResurrect({ state: input, index: 0n, funded: true, ingestion: DURABLE });
  check('bend-deep-active-noop', result.status === 'ok' && same(activeOf(result.state), [true]));
}
{
  const input = encode(2, entries([0, false], [1, false]));
  const result = wallet.receiveDeepResurrect({ state: input, index: 9n, funded: true, ingestion: DURABLE });
  check('bend-deep-unknown-index-noop', result.status === 'ok' &&
    same(Uint8Array.from(result.state), Uint8Array.from(input)));
}
{
  const input = encode(1, entries([0, false, ['aa.0']]));
  const result = wallet.receiveDeepResurrect({ state: input, index: 0n, funded: true, ingestion: DURABLE });
  check('bend-deep-preserves-seen', result.status === 'ok' && same(seenOf(result.state), [['aa.0']]));
}

// --- unsee (op 60) ---
{
  const input = encode(1, entries([0, true, ['aa.0', 'bb.0']]));
  const result = wallet.receiveUnsee({ state: input, index: 0n, outpoint: text.encode('aa.0') });
  check('bend-unsee-removes-only-mark', result.status === 'ok' &&
    same(seenOf(result.state), [['bb.0']]) && same(activeOf(result.state), [true]));
}
{
  const input = encode(1, entries([0, false, ['aa.0']]));
  const result = wallet.receiveUnsee({ state: input, index: 0n, outpoint: text.encode('aa.0') });
  check('bend-unsee-reactivates-entry', result.status === 'ok' &&
    same(activeOf(result.state), [true]) && same(seenOf(result.state), [[]]));
}
{
  const input = encode(1, entries([0, true, ['aa.0']]));
  const result = wallet.receiveUnsee({ state: input, index: 7n, outpoint: text.encode('aa.0') });
  check('bend-unsee-unknown-index-noop', result.status === 'ok' &&
    same(Uint8Array.from(result.state), Uint8Array.from(input)));
}
console.log('BEND_RECEIVE_TRANSITIONS_OK');
