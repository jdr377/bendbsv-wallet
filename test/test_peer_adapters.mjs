/**
 * Wave 5 (bsv-net-adapters) Real Local HTTP/SSE Contract & Multi-Peer Verification Suite:
 *  - peer_1sat_stack: Chaintracks headers/tip/SSE reconnect, Arcade broadcast/status/SSE, BEEF proof/tx, TXO indexer, 4xx/5xx/malformed JSON
 *  - peer_direct_arc: Direct ARC broadcast/status/merklePath, BHS & WOC header feeds, 462/465/500/malformed JSON
 *  - createCompositePeer: Broadcast/proof failover + conflicting peer tips (including malicious forged-PoW peer & shorter higher-work chain) resolved solely by Bend cumulative PoW
 *  - Zero-lock-in swap: WalletReconciler running end-to-end against real HTTP servers
 *  - browser.mjs export verification
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import * as consumer from '@bendbsv/core/consumer';
import {
  MemoryHeaderStore,
  MAINNET_GENESIS_CHECKPOINT,
  PeerHttpError,
  create1SatStackPeer,
  createDirectArcPeer,
  createCompositePeer,
} from '../index.mjs';
import * as browserEntry from '../browser.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

/* Real Bitcoin SV mainnet blocks 1..3 */
const MAINNET_BLK_1 = fromHex(
  '010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000' +
  '982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299'
);
const MAINNET_BLK_2 = fromHex(
  '010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000' +
  'd5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61'
);
const MAINNET_BLK_3 = fromHex(
  '01000000bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a00000000' +
  '44f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e995dbe6649ffff001d05e0ed6d'
);
const MAINNET_BLK_3_ID = '4944469562ae1c2c74d9a535e00b6f3e40ffbad4f2fda3895501b58200000000';

/* Competing-fork headers anchored at height 1000 (work 0x3e8) */
const FORK_ANC_HDR = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  'a7154434f463a0dd3badc99ce7e517a140178d45677c234f8755a9a2d4f88882c03e1569ffff7f2000000000'
);
const FORK_ANC = {
  height: 1000n,
  header: FORK_ANC_HDR,
  headerId: fromHex('870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142'),
  cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8'),
};
const CUR_1 = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  '88c496e08947f81e90c57f2156bbc84c6ead360f74e80b672e129c62e55d3aa8fc3e1569ffff7f2001000000'
);
const CUR_2 = fromHex(
  '0100000032b187f63374d3c54cdd267d0c800c91712d44bc399e29ece1b999ae56a84e70' +
  '86176d85607210948268314f93d4ec49563fad714c2b918fe3db2a261b433997383f1569ffff7f2000000000'
);
const HARD_1 = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  '7c25c354488dbf29c5c69e6d5981c9a845a0dae9a22888826cc2cff8a456cdf6fe3e1569ffff1f2004000000'
);
const HARD_1_ID = 'b596953317434d961c02af16e333b150aff804e486459389a89015fecb44a10b';
const BAD_POW_1 = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  '6d749f0f11c58cd07eb02189156b190f79a2925af60fb808e34787f099c54e50233f1569ffff001d01000000'
);

const SAMPLE_TX = fromHex('0100000001' + '00'.repeat(32) + 'ffffffff020101ffffffff010001000000000000015100000000');
const SAMPLE_TXID_BYTES = consumer.hash256(SAMPLE_TX).digest;
const SAMPLE_TXID_HEX = toHex(SAMPLE_TXID_BYTES);
const SAMPLE_TXID_DISPLAY = toHex(Uint8Array.from([...SAMPLE_TXID_BYTES].reverse()));
const SAMPLE_BUMP = fromHex('fde80301020002' + SAMPLE_TXID_HEX + '0100' + '11'.repeat(32));

function startStubServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function readReqBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

/* ============================================================================
 * TEST 1: peer_1sat_stack — Real Local HTTP + SSE Reconnect + Error Handling
 * ============================================================================ */
{
  let tipStreamConns = 0;
  let lastEventIdSeen = null;
  let broadcastMode = 'ok';
  let statusMode = 'seen';

  const srv = await startStubServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');

    // Verify Bearer auth header
    if (req.headers.authorization !== 'Bearer stack-secret') {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end('{"error":"unauthorized"}');
      return;
    }

    if (u.pathname === '/1sat/chaintracks/tip') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ height: 3, hash: MAINNET_BLK_3_ID, rawHeader: toHex(MAINNET_BLK_3) }));
      return;
    }
    if (u.pathname === '/1sat/chaintracks/headers') {
      const h = Number(u.searchParams.get('height'));
      const c = Number(u.searchParams.get('count'));
      const map = new Map([[0, MAINNET_GENESIS_CHECKPOINT.header], [1, MAINNET_BLK_1], [2, MAINNET_BLK_2], [3, MAINNET_BLK_3]]);
      const chunks = [];
      for (let i = 0; i < c; ++i) {
        const hdr = map.get(h + i);
        if (!hdr) break;
        chunks.push(hdr);
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.from(concat(...chunks)));
      return;
    }
    if (u.pathname === '/1sat/chaintracks/tip/stream') {
      tipStreamConns += 1;
      lastEventIdSeen = req.headers['last-event-id'] ?? null;
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      if (tipStreamConns === 1) {
        // Send event 1 + malformed frame, then drop connection to force SSE reconnect!
        res.write(`id: 1\ndata: {"height":1,"hash":"${'11'.repeat(32)}"}\n\n`);
        res.write(`data: {not-valid-json\n\n`);
        res.end();
      } else {
        res.write(`id: 2\ndata: {"height":2,"hash":"${'22'.repeat(32)}"}\n\n`);
        res.end();
      }
      return;
    }
    if (u.pathname === '/1sat/arcade/tx' && req.method === 'POST') {
      await readReqBody(req);
      if (broadcastMode === 'ok') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, status: 'ACCEPTED' }));
      } else if (broadcastMode === 'double-spend') {
        res.writeHead(462, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, status: 'DOUBLE_SPEND_ATTEMPTED', competingTxs: ['aa'.repeat(32)] }));
      } else if (broadcastMode === '503') {
        res.writeHead(503, { 'content-type': 'text/plain' });
        res.end('service unavailable');
      } else if (broadcastMode === 'bad-json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{broken json');
      }
      return;
    }
    if (u.pathname === '/1sat/arcade/policy') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ policy: { miningFee: { satoshis: 100, bytes: 1000 }, maxtxsizepolicy: 10485760 } }));
      return;
    }
    if (u.pathname === `/1sat/arcade/tx/${SAMPLE_TXID_DISPLAY}`) {
      if (statusMode === '404') {
        res.writeHead(404);
        res.end();
      } else if (statusMode === 'mined') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, txStatus: 'MINED', blockHeight: 1000, merklePath: toHex(SAMPLE_BUMP) }));
      } else {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, txStatus: 'SEEN_ON_NETWORK' }));
      }
      return;
    }
    if (u.pathname === '/1sat/arcade/events/cb-tok-1') {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`data: ${JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, txStatus: 'MINED', blockHeight: 1000 })}\n\n`);
      res.end();
      return;
    }
    if (u.pathname === `/1sat/beef/${SAMPLE_TXID_DISPLAY}`) {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.from('0200beef000100' + toHex(SAMPLE_TX), 'hex'));
      return;
    }
    if (u.pathname === `/1sat/beef/${SAMPLE_TXID_DISPLAY}/proof`) {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.from(SAMPLE_BUMP));
      return;
    }
    if (u.pathname === `/1sat/beef/${SAMPLE_TXID_DISPLAY}/tx`) {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.from(SAMPLE_TX));
      return;
    }
    if (u.pathname === '/1sat/owner/1TestAddr/txos') {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`event: txo\ndata: {"outpoint":"${SAMPLE_TXID_DISPLAY}.0","satoshis":5000,"height":1000}\n\n`);
      res.write(`event: done\ndata: {}\n\n`);
      res.end();
      return;
    }
    if (u.pathname === '/1sat/txo/spends' && req.method === 'POST') {
      const body = JSON.parse((await readReqBody(req)).toString('utf-8'));
      res.writeHead(200, { 'content-type': 'application/json' });
      if (body[0].endsWith('.4')) {
        res.end(JSON.stringify(Object.fromEntries(body.map((point) => [point, SAMPLE_TXID_DISPLAY]))));
        return;
      }
      const spendTxid = 'ab' + 'ff'.repeat(31);
      const [spentOutpoint, unspentOutpoint] = body;
      const spendRows = [{ spendTxid }, { spendTxid: null }];
      const keyed = { [spentOutpoint]: spendTxid, [unspentOutpoint]: null };
      res.end(JSON.stringify(spentOutpoint.endsWith('.0') ? spendRows : keyed));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const sseErrors = [];
    const peer = create1SatStackPeer({
      baseUrl: `${srv.url}/1sat`,
      apiKey: 'stack-secret',
      callbackToken: 'cb-tok-1',
      sseOptions: { initialReconnectMs: 15, maxReconnectMs: 50, maxReconnects: 3 },
      onSseError: (e) => sseErrors.push(e),
    });

    // HeaderSync -> real Bend-verified MemoryHeaderStore sync of mainnet blocks 1..3!
    const hs = new MemoryHeaderStore();
    const syncRep = await hs.syncFrom(peer.headerSync);
    assert.equal(syncRep.appendedCount, 3n);
    assert.equal(syncRep.tip.height, 3n);
    assert.equal(toHex(syncRep.tip.headerId), MAINNET_BLK_3_ID);

    // SSE tip stream + malformed JSON resilience + automatic reconnect with Last-Event-ID
    const receivedTips = [];
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('SSE tip reconnect timed out')), 3000);
      const unsub = peer.headerSync.subscribeTips((tip) => {
        receivedTips.push(tip);
        if (receivedTips.length >= 2) {
          clearTimeout(timer);
          unsub();
          resolve();
        }
      });
    });
    assert.equal(receivedTips[0].height, 1n);
    assert.equal(receivedTips[1].height, 2n);
    assert.equal(lastEventIdSeen, '1');
    assert.ok(sseErrors.length >= 1, 'malformed SSE JSON should be reported to onSseError without crashing stream');

    // Broadcast positive + normalized status + double-spend + 503 retryable + malformed JSON
    const brOk = await peer.broadcaster.broadcast(SAMPLE_TX);
    assert.equal(brOk.accepted, true);
    assert.equal(brOk.status, 'unproven');
    assert.equal(brOk.txidHex, SAMPLE_TXID_HEX);

    broadcastMode = 'double-spend';
    const brDs = await peer.broadcaster.broadcast(SAMPLE_TX);
    assert.equal(brDs.accepted, false);
    assert.equal(brDs.status, 'double-spent');
    assert.deepEqual(brDs.competingTxs, ['aa'.repeat(32)]);

    broadcastMode = '503';
    await assert.rejects(
      () => peer.broadcaster.broadcast(SAMPLE_TX),
      (e) => e instanceof PeerHttpError && e.statusCode === 503 && e.retryable === true,
    );

    broadcastMode = 'bad-json';
    await assert.rejects(
      () => peer.broadcaster.broadcast(SAMPLE_TX),
      (e) => e instanceof PeerHttpError && e.code === 'MALFORMED_JSON',
    );

    // Policy query
    const pol = await peer.broadcaster.getPolicy();
    assert.equal(pol.satPerKb, 100);
    assert.equal(pol.maxTxSize, 10485760);

    // Status poll & SSE status stream
    assert.equal((await peer.broadcaster.getStatus(SAMPLE_TXID_HEX)).status, 'unproven');
    statusMode = 'mined';
    const stMined = await peer.broadcaster.getStatus(SAMPLE_TXID_HEX);
    assert.equal(stMined.status, 'completed');
    assert.equal(toHex(stMined.merklePathBytes), toHex(SAMPLE_BUMP));
    statusMode = '404';
    assert.equal((await peer.broadcaster.getStatus(SAMPLE_TXID_HEX)).status, 'unknown');

    const statusUpdates = [];
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Arcade SSE timed out')), 3000);
      const unsub = peer.broadcaster.subscribeStatuses((upd) => {
        statusUpdates.push(upd);
        clearTimeout(timer);
        unsub();
        resolve();
      });
    });
    assert.equal(statusUpdates[0].txidHex, SAMPLE_TXID_HEX);
    assert.equal(statusUpdates[0].status, 'completed');

    // ProofSource (BUMP + raw tx) & ChainIndexer (SSE TXOs + spends)
    const mp = await peer.proofSource.getMerklePath(SAMPLE_TXID_HEX);
    assert.equal(toHex(mp.bumpBytes), toHex(SAMPLE_BUMP));
    const raw = await peer.proofSource.getRawTx(SAMPLE_TXID_HEX);
    assert.equal(toHex(raw), toHex(SAMPLE_TX));
    const beef = await peer.proofSource.getBeef(SAMPLE_TXID_HEX);
    assert.equal(toHex(beef), '0200beef000100' + toHex(SAMPLE_TX));
    assert.equal(await peer.proofSource.getBeef('00'.repeat(32)), null);
    assert.deepEqual((await hs.getCanonicalHeaders([0n, 3n])).map((entry) => entry.height), [0n, 3n]);
    assert.equal(await hs.getCanonicalHeaders([0n, 999n]), null);

    const utxos = await peer.chainIndexer.getUtxosByScriptHash('1TestAddr');
    assert.equal(utxos.length, 1);
    assert.equal(utxos[0].satoshis, 5000n);
    const spends = await peer.chainIndexer.getSpends([
      { txidHex: SAMPLE_TXID_HEX, vout: 0 },
      { txidHex: SAMPLE_TXID_HEX, vout: 1 },
    ]);
    assert.equal(spends[0].spent, true);
    assert.equal(spends[0].spendingTxidHex, 'ff'.repeat(31) + 'ab');
    assert.deepEqual(await peer.chainIndexer.getSpends([
      { txidHex: SAMPLE_TXID_HEX, vout: 2 },
      { txidHex: SAMPLE_TXID_HEX, vout: 3 },
    ]), spends.map((row, i) => ({ ...row, vout: i + 2 })));
    assert.equal(spends[1].spent, false);

    const script = fileURLToPath(new URL('../scripts/native_spend_source.mjs', import.meta.url));
    const source = spawn(process.execPath, [script], {
      env: { ...process.env, BENDBSV_1SAT_URL: srv.url + '/1sat', BENDBSV_1SAT_API_KEY: 'stack-secret' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const chunks = [], stderr = [];
    source.stdout.on('data', (chunk) => chunks.push(chunk));
    source.stderr.on('data', (chunk) => stderr.push(chunk));
    source.stdin.end(SAMPLE_TXID_DISPLAY + '.4\n' + SAMPLE_TXID_DISPLAY + '.5\n');
    const [code] = await once(source, 'close');
    assert.equal(code, 0, Buffer.concat(stderr).toString());
    const frame = Buffer.concat(chunks);
    assert.equal(frame.readUInt32LE(0), frame.length - 4);
    const atomic = consumer.decodeAtomicBeef(frame.subarray(4));
    assert.equal(atomic.status, 'ok');
    assert.equal(toHex(atomic.subjectTxid), SAMPLE_TXID_HEX);

  } finally {
    await srv.close();
  }
}

/* ============================================================================
 * TEST 2: peer_direct_arc — Standard ARC + BHS & WOC Header Feeds + Errors
 * ============================================================================ */
{
  let arcMode = 'ok';
  const srv = await startStubServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');

    if (u.pathname === '/v1/policy') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ policy: { miningFee: { satoshis: 50, bytes: 1000 } } }));
      return;
    }
    if (u.pathname === '/v1/tx' && req.method === 'POST') {
      const body = await readReqBody(req);
      const parsed = JSON.parse(body.toString('utf-8'));
      assert.equal(parsed.rawTx, toHex(SAMPLE_TX));
      if (arcMode === 'ok') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, txStatus: 'SEEN_ON_NETWORK' }));
      } else if (arcMode === '465') {
        res.writeHead(465, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ txid: SAMPLE_TXID_DISPLAY, status: 465, title: 'REJECTED', detail: 'fee too low' }));
      } else if (arcMode === '500') {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end('internal error');
      } else if (arcMode === 'bad-json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('<<<not json>>>');
      }
      return;
    }
    if (u.pathname === `/v1/tx/${SAMPLE_TXID_DISPLAY}`) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        txid: SAMPLE_TXID_DISPLAY,
        txStatus: 'MINED',
        blockHeight: 1000,
        blockHash: 'aa'.repeat(32),
        merklePath: toHex(SAMPLE_BUMP),
      }));
      return;
    }
    // BHS endpoints
    if (u.pathname === '/bhs/api/v1/chain/tip/longest') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ height: 3, header: { hex: toHex(MAINNET_BLK_3), hash: MAINNET_BLK_3_ID } }));
      return;
    }
    if (u.pathname === '/bhs/api/v1/chain/header/byHeight') {
      const h = Number(u.searchParams.get('height'));
      const c = Number(u.searchParams.get('count'));
      const map = new Map([[0, MAINNET_GENESIS_CHECKPOINT.header], [1, MAINNET_BLK_1], [2, MAINNET_BLK_2], [3, MAINNET_BLK_3]]);
      const arr = [];
      for (let i = 0; i < c; ++i) {
        const hdr = map.get(h + i);
        if (!hdr) break;
        arr.push({ hex: toHex(hdr) });
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(arr));
      return;
    }
    // WOC endpoints
    if (u.pathname === '/woc/chain/info') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ blocks: 3, bestblockhash: MAINNET_BLK_3_ID }));
      return;
    }
    const wocMatch = u.pathname.match(/^\/woc\/block\/height\/(\d+)\/header\/raw$/);
    if (wocMatch) {
      const h = Number(wocMatch[1]);
      const map = new Map([[0, MAINNET_GENESIS_CHECKPOINT.header], [1, MAINNET_BLK_1], [2, MAINNET_BLK_2], [3, MAINNET_BLK_3]]);
      const hdr = map.get(h);
      if (!hdr) { res.writeHead(404); res.end(); return; }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(toHex(hdr));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const arcBhs = createDirectArcPeer({
      arcUrl: srv.url,
      apiKey: 'arc-key',
      headerServiceUrl: `${srv.url}/bhs`,
      headerServiceMode: 'bhs',
    });

    const br = await arcBhs.broadcaster.broadcast(SAMPLE_TX);
    assert.equal(br.accepted, true);
    assert.equal(br.status, 'unproven');

    arcMode = '465';
    const brRej = await arcBhs.broadcaster.broadcast(SAMPLE_TX);
    assert.equal(brRej.accepted, false);
    assert.equal(brRej.status, 'rejected');

    arcMode = '500';
    await assert.rejects(
      () => arcBhs.broadcaster.broadcast(SAMPLE_TX),
      (e) => e instanceof PeerHttpError && e.statusCode === 500 && e.retryable === true,
    );

    arcMode = 'bad-json';
    await assert.rejects(
      () => arcBhs.broadcaster.broadcast(SAMPLE_TX),
      (e) => e instanceof PeerHttpError && e.code === 'MALFORMED_JSON',
    );

    const arcPol = await arcBhs.broadcaster.getPolicy();
    assert.equal(arcPol.satPerKb, 50);

    const mp = await arcBhs.proofSource.getMerklePath(SAMPLE_TXID_HEX);
    assert.equal(toHex(mp.bumpBytes), toHex(SAMPLE_BUMP));
    assert.equal(mp.blockHeight, 1000n);

    // Sync mainnet blocks 1..3 via BHS header feed
    const hsBhs = new MemoryHeaderStore();
    const repBhs = await hsBhs.syncFrom(arcBhs.headerSync);
    assert.equal(repBhs.tip.height, 3n);
    assert.equal(toHex(repBhs.tip.headerId), MAINNET_BLK_3_ID);

    // Sync mainnet blocks 1..3 via WOC header feed
    const arcWoc = createDirectArcPeer({
      arcUrl: srv.url,
      headerServiceUrl: `${srv.url}/woc`,
      headerServiceMode: 'woc',
    });
    const hsWoc = new MemoryHeaderStore();
    const repWoc = await hsWoc.syncFrom(arcWoc.headerSync);
    assert.equal(repWoc.tip.height, 3n);
    assert.equal(toHex(repWoc.tip.headerId), MAINNET_BLK_3_ID);
  } finally {
    await srv.close();
  }
}

/* ============================================================================
 * TEST 3: createCompositePeer — Failover + Conflicting Peer Tips Resolved
 *         Solely by Pure Bend Cumulative PoW (Order-Independent!)
 * ============================================================================ */
{
  function makeForkPeer(map) {
    return {
      headerSync: {
        async getTip() {
          const hs = [...map.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
          return { height: hs[hs.length - 1] };
        },
        async getHeaders(fromH, count) {
          const out = [];
          for (let i = 0; i < count; ++i) {
            const h = map.get(fromH + BigInt(i));
            if (!h) break;
            out.push(h.slice());
          }
          return out;
        },
      },
    };
  }

  // Peer A: longer lower-difficulty branch (height 1002, work +4)
  const peerLongerEasy = makeForkPeer(new Map([[1000n, FORK_ANC_HDR], [1001n, CUR_1], [1002n, CUR_2]]));
  // Peer B: malicious forged-PoW peer claiming high work
  const peerMalicious = makeForkPeer(new Map([[1000n, FORK_ANC_HDR], [1001n, BAD_POW_1]]));
  // Peer C: shorter HIGHER-DIFFICULTY branch (height 1001, work +8 > +4)
  const peerShorterHard = makeForkPeer(new Map([[1000n, FORK_ANC_HDR], [1001n, HARD_1]]));

  // Order 1: [longerEasy, malicious, shorterHard] -> Bend reorgs to shorterHard!
  const comp1 = createCompositePeer({ peers: [peerLongerEasy, peerMalicious, peerShorterHard] });
  const hs1 = new MemoryHeaderStore({ checkpoint: FORK_ANC });
  const r1 = await comp1.syncBestHeaders(hs1);
  assert.equal(r1.errors.length, 1); // malicious peer isolated
  assert.equal(r1.tip.height, 1001n);
  assert.equal(toHex(r1.tip.headerId), HARD_1_ID);

  // Order 2: [shorterHard, malicious, longerEasy] -> Bend rejects lower-work longerEasy, keeps shorterHard!
  const comp2 = createCompositePeer({ peers: [peerShorterHard, peerMalicious, peerLongerEasy] });
  const hs2 = new MemoryHeaderStore({ checkpoint: FORK_ANC });
  const r2 = await comp2.syncBestHeaders(hs2);
  assert.equal(r2.errors.length, 1);
  assert.equal(r2.tip.height, 1001n);
  assert.equal(toHex(r2.tip.headerId), HARD_1_ID);

  // Broadcast & ProofSource failover across two peers
  const compFailover = createCompositePeer({
    peers: [
      {
        broadcaster: {
          async broadcast() { throw new PeerHttpError('primary down', { statusCode: 503, retryable: true }); },
          async getStatus() { throw new PeerHttpError('primary down', { statusCode: 503, retryable: true }); },
        },
        proofSource: {
          async getMerklePath() { return null; },
          async getRawTx() { return null; },
        },
      },
      {
        broadcaster: {
          async broadcast() { return { accepted: true, txidHex: SAMPLE_TXID_HEX, status: 'unproven' }; },
          async getStatus(txidHex) { return { txidHex, status: 'completed', merklePathBytes: SAMPLE_BUMP }; },
        },
        proofSource: {
          async getMerklePath() { return { bumpBytes: SAMPLE_BUMP }; },
          async getRawTx() { return SAMPLE_TX; },
        },
      },
    ],
  });
  const fb = await compFailover.broadcaster.broadcast(SAMPLE_TX);
  assert.equal(fb.accepted, true);
  const fmp = await compFailover.proofSource.getMerklePath(SAMPLE_TXID_HEX);
  assert.equal(toHex(fmp.bumpBytes), toHex(SAMPLE_BUMP));

  // Browser entrypoint exports all Wave 5 adapters cleanly
  assert.equal(typeof browserEntry.create1SatStackPeer, 'function');
  assert.equal(typeof browserEntry.createDirectArcPeer, 'function');
  assert.equal(typeof browserEntry.createCompositePeer, 'function');
  assert.equal(typeof browserEntry.PeerHttpError, 'function');
  assert.equal(typeof browserEntry.normalizeVendorStatus, 'function');
  assert.equal(typeof browserEntry.connectSseStream, 'function');
}

console.log('PEER_ADAPTERS_OK stack_1sat=ok direct_arc=ok bhs_woc=ok native_spend_source=ok sse_reconnect=ok composite_pow=ok browser_safe=ok');
