#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { FileHeaderArchive, create1SatStackPeer, createPacedHeaderSync } from '../index.mjs';
import { headerNativePublisher } from './header_native.mjs';
import { bytesToHex } from '../src/runtime/header_store.mjs';

const { values } = parseArgs({
  options: {
    dir: { type: 'string' },
    peer: { type: 'string', default: 'http://127.0.0.1:18080/1sat' },
    'batch-size': { type: 'string', default: '2000' },
    'max-batches': { type: 'string', default: '1024' },
    'interval-ms': { type: 'string', default: '1000' },
    'native-archive': { type: 'string' },
    'native-worker': { type: 'string' },
  },
});
if (!values.dir) throw new Error('usage: node scripts/sync_headers.mjs --dir <archive-directory> [--peer <1sat-root>]');

if (!!values['native-archive'] !== !!values['native-worker']) {
  throw new Error('--native-archive and --native-worker must be provided together');
}
const publishWithNative = values['native-archive'] ?
  headerNativePublisher(values['native-archive'], values['native-worker']) : undefined;
const archive = new FileHeaderArchive(values.dir, { publishWithNative });
const peer = create1SatStackPeer({ baseUrl: values.peer });
const stop = new AbortController();
process.once('SIGINT', () => stop.abort(new Error('header sync interrupted')));
let peerTip;
const paced = createPacedHeaderSync({
  async getTip(options) {
    peerTip = await peer.headerSync.getTip(options);
    return peerTip;
  },
  getHeaders: (height, count, options) => peer.headerSync.getHeaders(height, count, options),
}, { intervalMs: Number(values['interval-ms']), signal: stop.signal });

const report = await archive.syncFrom(paced, {
  batchSize: Number(values['batch-size']),
  maxBatches: Number(values['max-batches']),
});
const id = bytesToHex(report.tip.headerId);
console.log(JSON.stringify({
  validation: 'mainnet-difficulty',
  archiveWriter: publishWithNative ? 'native-c' : 'javascript',
  from: report.previousHeight.toString(),
  height: report.tip.height.toString(),
  peerHeight: peerTip.height.toString(),
  caughtUp: report.tip.height === peerTip.height && id === peerTip.headerIdHex,
  added: report.appendedCount.toString(),
  canonicalTip: id,
}));
