import * as consumer from '@bendbsv/core/consumer';
import { IndexedDbHeaderStore } from '../src/adapters/header_store_indexeddb.mjs';
import { MAINNET_GENESIS_CHECKPOINT, bytesToHex, hexToBytes } from '../src/runtime/header_store.mjs';

function check(ok, message) {
  if (!ok) throw new Error(message);
}

function tipFields(tip) {
  return { height: tip.height.toString(), headerIdHex: bytesToHex(tip.headerId),
    cumulativeWorkHex: bytesToHex(tip.cumulativeWork) };
}

async function seed({ indexedDB, dbName }, fixture) {
  const store = new IndexedDbHeaderStore({ indexedDB, dbName });
  await store.getTip(); // Open the production schema and pin Genesis.
  const state = hexToBytes(fixture.anchor.state);
  const header = hexToBytes(fixture.anchor.header);
  const height = BigInt(fixture.anchor.height);
  const headerId = consumer.hash256(header).digest;
  const cumulativeWork = state.slice(40, 72);
  const record = { height, header, headerId, cumulativeWork, difficultyState: state };
  const genesis = MAINNET_GENESIS_CHECKPOINT;
  const metadata = { schema: 1, checkpoint: { ...tipFields(genesis), headerHex: bytesToHex(genesis.header) },
    tip: tipFields(record), headers: [], difficultyStateHex: fixture.anchor.state };
  // Stand in for the older, already authenticated prefix of the fixture.
  // Its intentionally sparse records cause a Genesis replay on reopen to fail.
  const db = await new Promise((resolve, reject) => {
    const req = indexedDB.open(dbName, 2);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction('header_archive', 'readwrite');
      tx.oncomplete = resolve;
      tx.onabort = () => reject(tx.error);
      tx.onerror = () => reject(tx.error);
      const table = tx.objectStore('header_archive');
      table.put({ id: JSON.stringify(['mainnet']), metadata });
      table.put({ id: JSON.stringify(['mainnet', 'height', height.toString()]), record });
      table.put({ id: JSON.stringify(['mainnet', 'hash', bytesToHex(headerId)]), height });
    });
  } finally {
    db.close?.();
  }
}

function peer(first, headers) {
  return {
    async getTip() {
      const id = consumer.hash256(headers.at(-1)).digest;
      return { height: first + BigInt(headers.length - 1), headerIdHex: bytesToHex(id) };
    },
    async getHeaders(height, count) {
      const offset = Math.max(0, Number(height - first));
      return height < first ? [] : headers.slice(offset, offset + count);
    },
  };
}

function easyHeader(original) {
  const bytes = original.slice();
  const view = new DataView(bytes.buffer);
  view.setUint32(72, 0x207fffff, true);
  for (let nonce = 0; ; nonce++) {
    view.setUint32(76, nonce, true);
    if (consumer.hash256(bytes).digest[31] < 0x7f) return bytes;
  }
}

export async function exerciseIndexedDbMainnet(options, fixture, phase) {
  const anchor = BigInt(fixture.anchor.height);
  const btc = hexToBytes(fixture.btc);
  const btcId = consumer.hash256(btc).digest;
  const common = hexToBytes(fixture.common);
  const bsv = fixture.bsv.map(hexToBytes);
  if (phase === 'start') {
    await seed(options, fixture);
    const store = new IndexedDbHeaderStore(options);
    const report = await store.syncFrom(peer(anchor + 1n, [common, btc]));
    check(report.tip.height === anchor + 2n && bytesToHex(report.tip.headerId) === bytesToHex(btcId),
      'competing historical branch failed to bootstrap');
    return;
  }

  const store = new IndexedDbHeaderStore(options);
  if (phase === 'reorg') {
    check((await store.getTip()).height === anchor + 2n, 'IndexedDB tip did not resume');
    const ancestor = anchor + 1n;
    const tie = await store.evaluateFork(ancestor, [bsv[0]]);
    check(tie.decision === 'keep-current', 'equal-work branch replaced the tip');
    const bad = easyHeader(bsv[0]);
    const parent = consumer.headerChainVerifyMainnetBatch(hexToBytes(fixture.anchor.state), [common]);
    check(consumer.headerChainVerifyBatch(parent.tip, [bad]).status === 'ok', 'wrong target fixture lacks PoW');
    await store.evaluateFork(ancestor, [bad]).then(
      () => { throw new Error('wrong declared difficulty replaced the tip'); },
      (err) => check(err.status === 'invalid-difficulty', 'unexpected wrong-target rejection'),
    );
    check(await store.findHeightByHash(btcId) === anchor + 2n, 'failed candidate changed the persisted hash index');
    const result = await store.syncFrom(peer(ancestor, [common, ...bsv.slice(0, 2)]), { reorgSearchWindow: 1 });
    check(result.reorgs.length === 1 && result.reorgs[0].commonAncestorHeight === ancestor,
      'genuine historical fork did not replace from the verified ancestor');
    check(await store.findHeightByHash(btcId) === null, 'orphaned hash remained canonical');
    return;
  }

  check(await store.getHeight() === anchor + 3n, 'replacement tip did not survive IndexedDB restart');
  check(await store.findHeightByHash(btcId) === null, 'reopen resurrected detached branch');
  const stale = new IndexedDbHeaderStore(options);
  check(await stale.getHeight() === anchor + 3n, 'second handle did not start at the replacement tip');
  const source = peer(anchor + 2n, bsv);
  const result = await store.syncFrom(source);
  check(result.tip.height === anchor + 4n &&
    bytesToHex(result.tip.headerId) === bytesToHex(consumer.hash256(bsv[2]).digest),
    'live sync after restart did not use the replacement branch state');
  await stale.syncFrom(source).then(
    () => { throw new Error('a stale handle overwrote the committed tip'); },
    (err) => check(err.status === 'conflict', 'stale branch should fail its IndexedDB compare-and-swap'),
  );
  check((await stale.getTip()).height === result.tip.height, 'stale handle did not reload the committed tip');
}
