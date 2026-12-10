import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FileHeaderArchive, MAINNET_GENESIS_CHECKPOINT } from '../index.mjs';
import { headerNativePublisher } from '../scripts/header_native.mjs';

const [executable, worker, fixtures] = process.argv.slice(2);
if (!executable || !worker || !fixtures) {
  throw new Error('usage: node test/test_header_archive_parity.mjs <native archive executable> <Bend worker> <header-chain fixtures.jsonl>');
}
const cases = new Map(readFileSync(fixtures, 'utf8').trim().split(/\r?\n/)
  .map((line) => JSON.parse(line)).map((row) => [row.id, row]));
const headersOf = (id) => cases.get(id).headers_hex.map((raw) => Buffer.from(raw, 'hex'));
const headers = headersOf('hc-mainnet-extend-1-to-3');
const publishWithNative = headerNativePublisher(executable, worker);
const base = mkdtempSync(join(tmpdir(), 'bendbsv-native-headers-'));

function headerId(header) {
  return createHash('sha256').update(createHash('sha256').update(header).digest()).digest();
}

// Synthetic easy-target branches over real Genesis. This deliberately tests
// declared-PoW fork selection and the archive, independently of mainnet nBits.
function fork(seed, count) {
  let prev = MAINNET_GENESIS_CHECKPOINT.header;
  const branch = [];
  for (let i = 0; i < count; i++) {
    const header = Buffer.alloc(80);
    header.writeUInt32LE(1);
    headerId(prev).copy(header, 4);
    header.writeUInt32LE(seed, 36);
    header.writeUInt32LE(1231006506 + i, 68);
    header.writeUInt32LE(0x207fffff, 72);
    for (let nonce = 0; ; nonce++) {
      header.writeUInt32LE(nonce, 76);
      if (headerId(header)[31] < 0x7f) break;
    }
    branch.push(header);
    prev = header;
  }
  return branch;
}

try {
  const nativeDir = join(base, 'native');
  const jsDir = join(base, 'js');
  const a = new FileHeaderArchive(nativeDir, { publishWithNative });
  const b = new FileHeaderArchive(jsDir);
  await a.appendHeaders(headers.slice(0, 2));
  await b.appendHeaders(headers.slice(0, 2));
  for (const dir of [nativeDir, jsDir]) {
    const legacyPath = join(dir, '0000000000000001.bha');
    const legacy = readFileSync(legacyPath).subarray(0, 80 * 3);
    legacy.write('BHA1');
    writeFileSync(legacyPath, legacy);
  }
  // Reopen the C archive via JS and the JS archive via C, qualifying legacy history first.
  await new FileHeaderArchive(nativeDir).appendHeaders(headers.slice(2));
  await new FileHeaderArchive(jsDir, { publishWithNative }).appendHeaders(headers.slice(2));
  const files = readdirSync(nativeDir).sort();
  assert.deepEqual(files, readdirSync(jsDir).sort());
  for (const file of files) {
    assert.deepEqual(readFileSync(join(nativeDir, file)), readFileSync(join(jsDir, file)), file);
  }
  assert.equal(await new FileHeaderArchive(nativeDir).getHeight(), 3n);

  const negativeDir = join(base, 'negative');
  const negative = new FileHeaderArchive(negativeDir);
  const previousTip = await negative.getTip();
  const invalid = headersOf('hc-mainnet-bad-pow');
  await assert.rejects(() => negative.appendHeaders(invalid), /rejected/);
  // Exercise the C verifier without the preceding JS verification.
  await assert.rejects(() => publishWithNative({
    directory: negativeDir, previousTip, first: 1n, headers: invalid,
  }), /Bend mainnet verification failed/);
  assert.equal(await new FileHeaderArchive(negativeDir).getHeight(), 0n);
  const nativeForkDir = join(base, 'native-fork');
  const jsForkDir = join(base, 'js-fork');
  const original = headers.slice(0, 2);
  const replacement = headers.slice(1);
  const wrongDifficulty = fork(1, 3);
  for (const [directory, publisher] of [[nativeForkDir, publishWithNative], [jsForkDir, undefined]]) {
    const store = new FileHeaderArchive(directory, { publishWithNative: publisher });
    await store.appendHeaders(original);
    const before = await store.getTip();
    await assert.rejects(() => store.evaluateFork(0n, wrongDifficulty), { status: 'invalid-difficulty' });
    if (publisher) {
      await assert.rejects(() => publisher({
        directory, previousTip: before, first: 1n, headers: wrongDifficulty,
      }), /status 39/);
    }
    assert.equal((await new FileHeaderArchive(directory, { publishWithNative: publisher })
      .evaluateFork(1n, replacement)).decision, 'reorg');
    const reopened = new FileHeaderArchive(directory);
    const rows = await reopened.getCanonicalHeaders([1n, 3n]);
    assert.deepEqual(Buffer.from(rows[0].header), original[0]);
    assert.deepEqual(Buffer.from(rows[1].header), replacement[1]);
  }
  for (const file of readdirSync(nativeForkDir)) {
    assert.deepEqual(readFileSync(join(nativeForkDir, file)), readFileSync(join(jsForkDir, file)), file);
  }
  console.log('HEADER_ARCHIVE_PARITY_OK genesis=ok restart=ok reorg=ok byte_identical=ok forged_pow=rejected wrong_difficulty=rejected legacy=qualified');
} finally {
  rmSync(base, { recursive: true, force: true });
}
