import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deriveRootKeyFromMnemonic } from '../src/runtime/root_keys.mjs';

const [endpoint, archiveTool, worker] = process.argv.slice(2);
assert.ok(endpoint && archiveTool && worker,
  'Usage: node test/test_native_wallet_recovery.mjs <wallet_endpoint> <header_archive> <bendbsv-worker>');

function native(command, args, input) {
  const distro = process.env.BSV_WSL_DISTRO;
  const [program, argv] = process.platform === 'win32'
    ? ['wsl.exe', [...(distro ? ['-d', distro] : []), '--exec', command, ...args]]
    : [command, args];
  const result = spawnSync(program, argv, { input, encoding: 'utf8', timeout: 30000 });
  if (result.error) throw result.error;
  return result;
}

function nativeOk(command, args, input) {
  const result = native(command, args, input);
  assert.equal(result.status, 0, `${args[0] ?? command} failed: ${result.stderr.trim()}`);
  return result.stdout.trim();
}

const fixturePath = process.env.BENDBSV_HD_FIXTURES ?? fileURLToPath(new URL(
  '../../bendbsv/conformance/fixtures/hd/runtime_fixtures.jsonl', import.meta.url,
));
const fixtures = (await readFile(fixturePath, 'utf8')).trim().split(/\r?\n/).map((line) => JSON.parse(line));
const published = fixtures.find((fixture) => fixture.id === 'hd-runtime-brc75-published');
const badChecksum = fixtures.find((fixture) => fixture.id === 'hd-runtime-mnemonic-checksum');
assert.ok(published && badChecksum, `Missing BRC-75 recovery fixtures in ${path.basename(fixturePath)}`);
const phraseOf = (fixture) => Buffer.from(fixture.args[0], 'hex').toString('utf8');
const pubHex = (root) => Buffer.from(root.identityPub).toString('hex');

const temp = nativeOk('mktemp', ['-d', '/tmp/bendbsv-recovery-fixture-XXXXXXXX']);
assert.match(temp, /^\/tmp\/bendbsv-recovery-fixture-[a-zA-Z0-9]{8}$/);
const restoredDir = `${temp}/restore`;
const keyFile = `${restoredDir}/identity.brc75-v1`;
const profileInfo = (profile) => JSON.parse(nativeOk(endpoint, ['profile-info', profile, worker]));
const restore = (profile, phrase) => nativeOk(endpoint, ['restore-recovery', profile, worker], `${phrase}\n`);

try {
  const phrase = phraseOf(published);
  const jsRoot = deriveRootKeyFromMnemonic({ mnemonic: phrase, keyScheme: 'brc75-v1' });
  assert.equal(Buffer.from(jsRoot.identityPriv).toString('hex'), published.expected.value);
  assert.equal(restore(restoredDir, `  ${phrase.replaceAll(' ', '\t  ')}\r`), '');
  assert.deepEqual(profileInfo(restoredDir), { key_scheme: 'brc75-v1', identity_key: pubHex(jsRoot) });
  assert.equal(nativeOk('stat', ['-c', '%a', keyFile]), '600');
  assert.equal(nativeOk('stat', ['-c', '%a', restoredDir]), '700');

  const generated = nativeOk(endpoint, ['generate-recovery', worker]);
  assert.match(generated, /^[a-z]+(?: [a-z]+){11}$/);
  const generatedRoot = deriveRootKeyFromMnemonic({ mnemonic: generated, keyScheme: 'brc75-v1' });
  const created = `${temp}/created`;
  const reopened = `${temp}/fresh-restore`;
  restore(created, generated);
  restore(reopened, generated);
  assert.deepEqual(profileInfo(created), { key_scheme: 'brc75-v1', identity_key: pubHex(generatedRoot) });
  assert.deepEqual(profileInfo(reopened), profileInfo(created));

  const invalid = phraseOf(badChecksum);
  assert.throws(() => deriveRootKeyFromMnemonic({ mnemonic: invalid, keyScheme: 'brc75-v1' }));
  for (const input of [`${invalid}\n`, Buffer.from(`${phrase}\0\n`), `${'a'.repeat(256)}\n`]) {
    const rejected = `${temp}/reject`;
    const attempt = native(endpoint, ['restore-recovery', rejected, worker], input);
    assert.equal(attempt.status, 1);
    assert.equal(attempt.stdout, '');
    assert.equal(native('test', ['-e', rejected]).status, 1);
  }
  assert.equal(native(endpoint, ['restore-recovery', restoredDir, worker], `${generated}\n`).status, 1);
  assert.equal(native(endpoint, ['init', restoredDir]).status, 1);
  assert.equal(profileInfo(restoredDir).identity_key, pubHex(jsRoot));

  const legacy = `${temp}/legacy`;
  nativeOk(endpoint, ['init', legacy]);
  const legacyInfo = profileInfo(legacy);
  assert.equal(legacyInfo.key_scheme, 'legacy-random');
  assert.equal(native(endpoint, ['restore-recovery', legacy, worker], `${phrase}\n`).status, 1);
  assert.deepEqual(profileInfo(legacy), legacyInfo);

  const headers = `${temp}/headers`;
  const requests = [
    { id: 'start', protocol: 1, op: 'hello' },
    { id: 'finish', protocol: 1, op: 'shutdown' },
  ].map((request) => JSON.stringify(request)).join('\n') + '\n';
  const responses = nativeOk(endpoint, ['serve-operator', reopened, worker, archiveTool, headers, '0'], requests)
    .split(/\r?\n/).map((line) => JSON.parse(line));
  assert.deepEqual(responses.map(({ id, ok }) => [id, ok]), [['start', true], ['finish', true]]);
  console.log('NATIVE_WALLET_RECOVERY_OK shared_brc75=ok fresh_restore=ok invalid_words=ok no_overwrite=ok endpoint_reopen=ok');
} finally {
  nativeOk('python3', ['-c', 'import shutil,sys; shutil.rmtree(sys.argv[1])', temp]);
}
