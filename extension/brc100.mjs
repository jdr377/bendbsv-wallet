import { checkActionLabels, validActionDescription as paymentDescription } from '../src/runtime/wallet_runtime.mjs';
import { limits, brc205ParseVersion } from '@bendbsv/core/consumer';
import { lockingScriptToP2pkhAddress } from '../src/runtime/address.mjs';
import { reverseHex } from '../src/adapters/net_http.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const directMethods = new Set([
  'getNetwork', 'getHeight', 'getHeaderForHeight', 'getPublicKey',
  'revealCounterpartyKeyLinkage', 'revealSpecificKeyLinkage',
  'encrypt', 'decrypt', 'createHmac', 'verifyHmac', 'createSignature', 'verifySignature',
  'listOutputs', 'listActions', 'relinquishOutput',
  'acquireCertificate', 'listCertificates', 'proveCertificate', 'relinquishCertificate',
  'discoverByIdentityKey', 'discoverByAttributes',
]);
const emptyMethods = new Set(['getVersion', 'isAuthenticated', 'waitForAuthentication', 'getNetwork', 'getHeight']);
const basketArgs = new Set(['basket', 'limit', 'offset', 'tags', 'tagQueryMode', 'seekPermission', 'includeTags', 'includeLabels', 'includeCustomInstructions', 'include', 'includeEntireTransactions']);

export function failure(code, message, kind) {
  const safeCode = Number.isInteger(code) && code >= 1 && code <= 255 ? code : 1;
  const desc = typeof message === 'string' && encoder.encode(message).length >= 20 && encoder.encode(message).length <= 200
    ? message
    : 'Wallet operation failed BRC-100 validation or policy check.';
  return Object.assign(new Error(desc), {
    name: 'WalletError',
    status: 'error',
    isError: true,
    code: safeCode,
    description: desc,
    kind,
  });
}

const invalid = (message) => failure(6, message);
const unsupported = (message) => failure(2, message);

export function webOrigin(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' ||
        (parsed.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(parsed.hostname))) {
      return parsed.origin;
    }
  } catch {}
  return null;
}

export function callerOrigin(sender, extensionId) {
  const origin = webOrigin(sender.url);
  if (sender.id !== extensionId || !sender.tab || sender.frameId !== 0 ||
      !origin || sender.origin !== origin ||
      (sender.documentLifecycle && sender.documentLifecycle !== 'active')) {
    throw failure(1, 'Only the active top-level site can request a wallet connection.');
  }
  return origin;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function walletNumber(value) {
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 0) throw failure(1, 'Wallet value cannot be represented by this interface.');
  return n;
}

// BRC-100 lines 2001-2006 & BRC-112 lines 49-58: exact through 2^53, may round
// above as a finite integer strictly below 2^64; values >= 2^64 or values whose
// float64 conversion rounds to 2^64 (e.g. 2^64 - 1) MUST fail without wrapping.
export function balanceSummaryNumber(value) {
  if (typeof value === 'bigint') {
    if (value < 0n || value >= (1n << 64n)) {
      throw failure(1, 'Wallet balance exceeds 64-bit wire summary bounds.');
    }
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0 || n >= 2 ** 64) {
      throw failure(1, 'Wallet balance rounds to or above 2^64 wire ceiling.');
    }
    return n;
  }
  if (typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value) && value >= 0 && value < 2 ** 64) {
    return value;
  }
  throw failure(1, 'Wallet balance cannot be represented as a finite nonnegative integer.');
}

function validText(value) {
  return typeof value === 'string' && value.length > 0 && encoder.encode(value).length <= 300;
}

export function validVersionString(value) {
  if (typeof value !== 'string') return false;
  const parsed = brc205ParseVersion(value);
  return parsed.status === 'ok' &&
    (parsed.kind === 'parsed' || (parsed.kind === 'base-only' && !parsed.attributesInvalid));
}

// BRC-100 lines 362-375 & 546 (interoperable 5..300 ASCII intersection with BRC-46/99):
// lowercase ASCII letters, digits, single spaces only, trimmed, no consecutive
// spaces, no trailing " basket", not "default", no "admin" prefix, no "p " prefix.
function checkApplicationBasket(value, { allowChange = false } = {}) {
  if (typeof value !== 'string') throw invalid('Invalid BRC-100 basket identifier.');
  const lower = value.toLowerCase();
  if (lower === 'default' || lower === 'internal-vault' || (!allowChange && lower === 'change')) {
    throw failure(1, 'This basket name is reserved by the wallet.');
  }
  if (lower.startsWith('admin')) {
    throw failure(1, 'This basket prefix is reserved by the wallet.');
  }
  if (lower.startsWith('p ')) {
    throw failure(1, 'This BRC-99 permissioned basket prefix is reserved.');
  }
  if (value.length < 5 || value.length > 300 || !/^[a-z0-9]+(?: [a-z0-9]+)*$/.test(value) || value.endsWith(' basket')) {
    throw invalid('Invalid BRC-100 basket identifier.');
  }
}

function checkListOutputsBasket(value) {
  if (typeof value !== 'string' || value.length < 5 || value.length > 300) {
    throw invalid('Invalid BRC-100 basket identifier.');
  }
  if (value.startsWith('balance ')) {
    checkApplicationBasket(value.slice(8), { allowChange: true });
    return;
  }
  checkApplicationBasket(value, { allowChange: true });
}

async function listOutputs(runtime, args, origin) {
  if (Object.keys(args).some((key) => !basketArgs.has(key))) {
    throw unsupported('This output listing option is unavailable.');
  }
  const { basket, limit = 10, offset = 0, tags = [], tagQueryMode = 'any', seekPermission, includeTags, includeLabels, includeCustomInstructions, include, includeEntireTransactions } = args;
  if ((include !== undefined && !['locking scripts', 'entire transactions'].includes(include)) ||
      (includeEntireTransactions === true && include === 'locking scripts')) {
    throw invalid('Invalid output inclusion mode.');
  }
  if ([includeTags, includeLabels, includeCustomInstructions, includeEntireTransactions].some((flag) => flag !== undefined && typeof flag !== 'boolean')) {
    throw invalid('Invalid output-list flags.');
  }
  checkListOutputsBasket(basket);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 10000 ||
      !Number.isSafeInteger(offset) || offset < -4294967296 || offset > 4294967295 ||
      !Array.isArray(tags) || tags.length > 10000 ||
      !tags.every(validText) || !['any', 'all'].includes(tagQueryMode) ||
      (seekPermission !== undefined && typeof seekPermission !== 'boolean')) {
    throw invalid('Invalid BRC-100 output-list arguments.');
  }
  const isBalance = basket.startsWith('balance ');
  const result = await runtime.listOutputs({
    basket, limit, offset, tags, tagMode: tagQueryMode, origin, includeLabels, seekPermission,
    includeDetails: !isBalance && (include === 'locking scripts' || includeCustomInstructions === true),
    includeEntireTransactions: !isBalance && (include === 'entire transactions' || includeEntireTransactions === true),
  });
  if (isBalance) {
    return {
      totalOutputs: balanceSummaryNumber(result.satoshis),
      outputs: [],
    };
  }
  return {
    totalOutputs: walletNumber(result.total),
    ...(result.BEEF ? { BEEF: Array.from(result.BEEF) } : {}),
    outputs: result.rows.map((row) => ({
      outpoint: reverseHex(bytesToHex(row.txid)) + '.' + row.vout,
      satoshis: walletNumber(row.satoshis),
      ...(include === 'locking scripts' ? { lockingScript: bytesToHex(row.lockingScript) } : {}),
      ...(includeCustomInstructions && row.customInstructions != null
        ? { customInstructions: decoder.decode(row.customInstructions) } : {}),
      spendable: row.spendable,
      ...(includeLabels && row.labels ? { labels: row.labels } : {}),
      ...(includeTags ? { tags: row.tags.map((tag) => decoder.decode(tag)) } : {}),
    })),
  };
}

function actionLabels(labels, options) {
  try {
    return checkActionLabels(labels, options);
  } catch (error) {
    throw failure(error.status === 'permission-denied' ? 1 : 6, error.message);
  }
}

const actionFlags = new Set(['includeLabels', 'includeInputs', 'includeInputSourceLockingScripts',
  'includeInputUnlockingScripts', 'includeOutputs', 'includeOutputLockingScripts', 'seekPermission']);

async function listActions(runtime, args, origin) {
  const { labels, labelQueryMode = 'any', limit = 10, offset = 0, ...flags } = args;
  if (Object.keys(flags).some(key => !actionFlags.has(key))) throw unsupported('Unknown history option.');
  if (!['any', 'all'].includes(labelQueryMode) || !Number.isInteger(limit) || limit < 1 || limit > 10000 ||
      !Number.isInteger(offset) || offset < -4294967296 || offset > 4294967295 ||
      Object.values(flags).some(flag => typeof flag !== 'boolean')) {
    throw invalid('Invalid BRC-100 history query.');
  }
  return runtime.listActions({
    origin,
    labels: actionLabels(labels, { allowTimeControls: true, labelModules: runtime.labelModules ?? [], operation: 'query' }),
    labelQueryMode, limit, offset, ...flags,
  });
}

function callerFunding(inputs, inputBEEF) {
  if (!inputs.length) {
    if (inputBEEF !== undefined) throw unsupported('This payment requires an explicit input for caller funding BEEF.');
    return undefined;
  }
  if (inputs.length > limits.buildSources || !Array.isArray(inputBEEF) || !inputBEEF.length ||
      inputBEEF.length > limits.receiptBytes || !inputBEEF.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
    throw invalid('Caller inputs require bounded funding BEEF.');
  }
  const points = new Set();
  const rows = inputs.map((input) => {
    if (!input || Object.keys(input).some((key) => !['outpoint', 'inputDescription', 'unlockingScriptLength', 'unlockingScript', 'sequenceNumber'].includes(key))) {
      throw invalid('Invalid caller input fields.');
    }
    const { outpoint, inputDescription, unlockingScriptLength, unlockingScript, sequenceNumber = 0xffffffff } = input;
    const match = typeof outpoint === 'string' && /^([a-f0-9]{64})\.([0-9]{1,10})$/i.exec(outpoint);
    const vout = match ? Number(match[2]) : -1;
    const supplied = unlockingScript !== undefined;
    const validScript = typeof unlockingScript === 'string' && unlockingScript.length <= limits.dataBytes * 2 &&
      /^(?:[a-f0-9]{2})*$/i.test(unlockingScript);
    const validLength = Number.isInteger(unlockingScriptLength) && unlockingScriptLength > 0 &&
      unlockingScriptLength <= limits.dataBytes;
    const validUnlocking = supplied
      ? validScript && (unlockingScriptLength === undefined || (validLength && unlockingScriptLength === unlockingScript.length / 2))
      : validLength;
    if (!match || vout > 0xffffffff || !paymentDescription(inputDescription) || !validUnlocking ||
        !Number.isInteger(sequenceNumber) || sequenceNumber < 0 || sequenceNumber > 0xffffffff) {
      throw invalid('Invalid caller input.');
    }
    const txid = match[1].toLowerCase();
    const point = txid + '.' + vout;
    if (points.has(point)) throw invalid('Duplicate caller input.');
    points.add(point);
    return {
      txid: Uint8Array.from(reverseHex(txid).match(/../g), (byte) => parseInt(byte, 16)),
      vout, sequence: sequenceNumber, inputDescription,
      unlockingSize: supplied ? unlockingScript.length / 2 : unlockingScriptLength,
      ...(supplied ? { unlockingScript: Uint8Array.from(unlockingScript.match(/../g) ?? [], (byte) => parseInt(byte, 16)) } : {}),
    };
  });
  return { inputs: rows, beef: Uint8Array.from(inputBEEF) };
}

function paymentRequest(args, network) {
  const { description, outputs, options = {}, inputs = [], labels = [], inputBEEF, version = 1, lockTime = 0 } = args;
  const fields = ['description', 'outputs', 'options', 'inputs', 'labels', 'inputBEEF', 'version', 'lockTime'];
  if (!Array.isArray(inputs) || !Array.isArray(labels) || !options || typeof options !== 'object' || Array.isArray(options) ||
      !paymentDescription(description) || !Array.isArray(outputs)) {
    throw invalid('Invalid BRC-100 createAction arguments.');
  }
  if (Object.keys(args).some((key) => !fields.includes(key))) {
    throw unsupported('Additional createAction fields are unavailable.');
  }
  if (!Number.isSafeInteger(lockTime) || lockTime < 0 || lockTime > 0xffffffff) {
    throw invalid('Invalid transaction lockTime.');
  }
  if (outputs.length < 1 || outputs.length > limits.buildRecipients) {
    throw invalid('Provide a supported number of payment outputs.');
  }
  if (!Number.isSafeInteger(version) || version < 0 || version > 0xffffffff) throw invalid('Invalid transaction version.');
  const boolFlags = new Set(['signAndProcess', 'acceptDelayedBroadcast', 'noSend', 'randomizeOutputs', 'returnTXIDOnly']);
  for (const [key, value] of Object.entries(options)) {
    if (boolFlags.has(key)) {
      if (typeof value !== 'boolean') throw invalid('Invalid createAction option.');
      continue;
    }
    if (key === 'trustSelf') {
      if (value !== 'known') throw invalid('Invalid createAction trustSelf option.');
      continue;
    }
    if (key === 'knownTxids' || key === 'sendWith') {
      if (!Array.isArray(value) || !value.every((t) => typeof t === 'string' && /^[0-9a-fA-F]{64}$/.test(t))) {
        throw invalid('Invalid createAction txid list option.');
      }
      continue;
    }
    if (key === 'noSendChange') {
      if (!Array.isArray(value) || !value.every((op) => typeof op === 'string' && /^[0-9a-fA-F]{64}\.[0-9]{1,10}$/.test(op))) {
        throw invalid('Invalid createAction noSendChange option.');
      }
      continue;
    }
    throw unsupported('This createAction option is not implemented.');
  }
  const recipients = outputs.map((output) => {
    if (!output || typeof output !== 'object' || Array.isArray(output)) throw invalid('Invalid payment output.');
    const { lockingScript, satoshis, outputDescription, basket, customInstructions, tags } = output;
    if (Object.keys(output).some((key) => !['lockingScript', 'satoshis', 'outputDescription', 'basket', 'customInstructions', 'tags'].includes(key))) {
      throw unsupported('Unknown createAction output field.');
    }
    if (!Number.isSafeInteger(satoshis) || satoshis < 1 || satoshis > 2100000000000000 ||
        !paymentDescription(outputDescription) || typeof lockingScript !== 'string' ||
        lockingScript.length > limits.dataBytes * 2 || !/^(?:[a-f0-9]{2})*$/i.test(lockingScript)) {
      throw invalid('Invalid payment output.');
    }
    if (basket !== undefined) checkApplicationBasket(basket, { allowChange: false });
    if (customInstructions !== undefined && (typeof customInstructions !== 'string' || encoder.encode(customInstructions).length > 1000)) {
      throw invalid('Invalid output customInstructions.');
    }
    if (tags !== undefined && (!Array.isArray(tags) || tags.length > limits.buildRecipients || !tags.every(validText))) {
      throw invalid('Invalid output tags.');
    }
    const script = Uint8Array.from(lockingScript.match(/../g) ?? [], (byte) => parseInt(byte, 16));
    return {
      lockingScript: script, satoshis: BigInt(satoshis), outputDescription,
      address: lockingScriptToP2pkhAddress(script, network),
      ...(basket !== undefined ? { basket } : {}),
      ...(customInstructions !== undefined ? { customInstructions } : {}),
      ...(tags !== undefined ? { tags } : {}),
    };
  });
  const funding = callerFunding(inputs, inputBEEF);
  return {
    description, recipients, version, lockTime, callerFunding: funding, labels: actionLabels(labels),
    noSend: options.noSend === true,
    randomizeOutputs: options.randomizeOutputs ?? true,
    defer: options.signAndProcess === false || inputs.some((input) => input.unlockingScriptLength !== undefined),
    returnTXIDOnly: options.returnTXIDOnly === true,
  };
}

const reservedBaskets = new Set(['default', 'change', 'internal-vault']);

function importRequest(args) {
  const { tx, outputs, description, labels = [], seekPermission = true } = args;
  if (Object.keys(args).some((key) => !['tx', 'outputs', 'description', 'labels', 'seekPermission'].includes(key)) ||
      !paymentDescription(description) || !Array.isArray(tx) || !tx.length || tx.length > limits.receiptBytes ||
      !tx.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255) ||
      !Array.isArray(outputs) || !outputs.length || outputs.length > limits.buildRecipients ||
      !Array.isArray(labels) || typeof seekPermission !== 'boolean') {
    throw invalid('Invalid BRC-100 internalizeAction arguments.');
  }
  if (!seekPermission) throw failure(1, 'Importing a transaction requires wallet approval.');

  const specs = outputs.map((output) => {
    if (!output || typeof output !== 'object' || Array.isArray(output) ||
        Object.keys(output).some((key) => !['outputIndex', 'protocol', 'paymentRemittance', 'insertionRemittance'].includes(key))) {
      throw invalid('Invalid import output.');
    }
    const { outputIndex, protocol, paymentRemittance, insertionRemittance } = output;
    if (!Number.isInteger(outputIndex) || outputIndex < 0 || outputIndex > 0xffffffff) throw invalid('Invalid output index.');
    if (protocol === 'wallet payment' && paymentRemittance && insertionRemittance === undefined) {
      const { derivationPrefix, derivationSuffix, senderIdentityKey } = paymentRemittance;
      if (Object.keys(paymentRemittance).some((key) => !['derivationPrefix', 'derivationSuffix', 'senderIdentityKey'].includes(key)) ||
          ![derivationPrefix, derivationSuffix].every((value) => typeof value === 'string' && value.length > 0 &&
            value.length <= 800 && /^[A-Za-z0-9+/]+={0,2}$/.test(value)) ||
          typeof senderIdentityKey !== 'string' || !/^0[23][a-f0-9]{64}$/i.test(senderIdentityKey)) {
        throw invalid('Invalid wallet payment remittance.');
      }
      return { outputIndex, protocol: 'wallet-payment', derivationPrefix, derivationSuffix,
        senderIdentityKey: Uint8Array.from(senderIdentityKey.match(/../g), (byte) => parseInt(byte, 16)) };
    }
    if (protocol === 'basket insertion' && insertionRemittance && paymentRemittance === undefined) {
      const { basket, customInstructions, tags = [] } = insertionRemittance;
      if (Object.keys(insertionRemittance).some((key) => !['basket', 'customInstructions', 'tags'].includes(key)) ||
          !Array.isArray(tags) || tags.length > limits.buildRecipients || !tags.every(validText) ||
          (customInstructions !== undefined && (typeof customInstructions !== 'string' || encoder.encode(customInstructions).length > 1000))) {
        throw invalid('Invalid basket remittance.');
      }
      checkApplicationBasket(basket, { allowChange: false });
      if (tags.some((tag) => tag.startsWith('p nosend '))) {
        throw failure(1, 'This basket or tag is reserved by the wallet.');
      }
      return { outputIndex, protocol, basket, tags, customInstructions };
    }
    throw invalid('Supply the remittance matching the output protocol.');
  });
  return { atomicBeef: Uint8Array.from(tx), outputs: specs, description, labels: actionLabels(labels) };
}

function draftReference(reference) {
  if (typeof reference !== 'string' || !/^[A-Za-z0-9+/]{24}$/.test(reference)) {
    throw invalid('A BendBSV prepared payment reference is required.');
  }
  return reference;
}

function signRequest(args) {
  const { reference, spends, options = {} } = args;
  if (Object.keys(args).some((key) => !['reference', 'spends', 'options'].includes(key)) ||
      !spends || typeof spends !== 'object' || Array.isArray(spends) ||
      !options || typeof options !== 'object' || Array.isArray(options)) {
    throw invalid('Invalid BRC-100 signAction arguments.');
  }
  const entries = Object.entries(spends);
  if (entries.length > limits.buildSources) throw invalid('Too many caller signatures.');
  const callerSpends = entries.map(([index, spend]) => {
    const inputIndex = Number(index);
    if (!/^(0|[1-9][0-9]*)$/.test(index) || !Number.isSafeInteger(inputIndex) ||
        !spend || Object.keys(spend).some((key) => !['unlockingScript', 'sequenceNumber'].includes(key))) {
      throw invalid('Invalid caller signature index.');
    }
    const { unlockingScript, sequenceNumber } = spend;
    if (typeof unlockingScript !== 'string' || unlockingScript.length > limits.dataBytes * 2 ||
        !/^(?:[a-f0-9]{2})*$/i.test(unlockingScript) ||
        (sequenceNumber !== undefined && (!Number.isInteger(sequenceNumber) || sequenceNumber < 0 || sequenceNumber > 0xffffffff))) {
      throw invalid('Invalid caller unlocking script.');
    }
    const script = Uint8Array.from(unlockingScript.match(/../g) ?? [], (byte) => parseInt(byte, 16));
    return { inputIndex, unlockingScript: script, sequenceNumber };
  });
  for (const [key, value] of Object.entries(options)) {
    if ((key === 'returnTXIDOnly' || key === 'acceptDelayedBroadcast' || key === 'noSend') && typeof value === 'boolean') continue;
    if (key === 'sendWith' && Array.isArray(value) && value.every((t) => typeof t === 'string' && /^[0-9a-fA-F]{64}$/.test(t))) continue;
    throw unsupported('This signAction option is not implemented.');
  }
  return { reference: draftReference(reference), callerSpends, returnTXIDOnly: options.returnTXIDOnly === true, noSend: options.noSend === true };
}

function withCertificateBytes(record) {
  if (!record || record.certificateBinary === undefined) return record;
  const bytes = record.certificateBinary;
  if (!Array.isArray(bytes) || bytes.length > 64512 ||
      bytes.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw invalid('Invalid BRC-52 certificate bytes.');
  }
  return { ...record, certificateBinary: Uint8Array.from(bytes) };
}

function certificateForPage(record) {
  return { ...record, certificateBinary: Array.from(record.certificateBinary) };
}

function mapRuntimeError(error) {
  if (error?.isError && Number.isInteger(error.code)) throw error;
  const st = error?.status;
  if (st === 'bad-argument' || st === 'invalid-format' || st === 'too-long' || st === 'truncated') {
    throw invalid(error?.message || 'Invalid BRC-100 operation arguments.');
  }
  if (st === 'unsupported' || st === 'missing-dependency') {
    throw unsupported(error?.message || 'This BRC-100 operation is not supported by the current wallet configuration.');
  }
  if (st === 'permission-denied' || st === 'crypto-invalid' || st === 'auth-failed') {
    throw failure(1, error?.message || 'Wallet operation failed permission or cryptographic verification.');
  }
  throw error;
}

function checkAllowedKeys(args, allowed) {
  if (Object.hasOwn(args, 'wantPrivate')) {
    throw unsupported('Private key export is forbidden by BRC-42/BRC-100.');
  }
  if (Object.keys(args).some((k) => !allowed.has(k))) {
    throw invalid('Unexpected BRC-100 method argument field.');
  }
}

function checkByteArray(value, name, exactLen = null) {
  if (!Array.isArray(value) || value.length > limits.dataBytes ||
      (exactLen !== null && value.length !== exactLen) ||
      value.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) {
    throw invalid(`Invalid BRC-100 ${name} byte array.`);
  }
}

export async function handleBrc100(request, origin, { version, getAuthorizedWallet, requestConnection, createPayment, signPayment, abortPayment, importAction }) {
  const { method, args, originator } = request;
  if (typeof method !== 'string' || !args || typeof args !== 'object' || Array.isArray(args)) {
    throw invalid('Invalid BRC-100 request.');
  }
  if (originator !== undefined && (typeof originator !== 'string' ||
      originator.toLowerCase() !== new URL(origin).host.toLowerCase())) {
    throw failure(6, 'The requested originator does not match this site.');
  }
  if (emptyMethods.has(method) && Object.keys(args).length !== 0) {
    throw invalid('This wallet method does not accept arguments.');
  }
  if (method === 'getVersion') {
    if (!validVersionString(version)) {
      throw failure(1, 'Wallet version string failed BRC-100 validation.');
    }
    return { version };
  }
  if (!directMethods.has(method) && method !== 'isAuthenticated' && method !== 'waitForAuthentication' &&
      !(method === 'createAction' && createPayment) && !(method === 'signAction' && signPayment) &&
      !(method === 'abortAction' && abortPayment) && !(method === 'internalizeAction' && importAction)) {
    throw unsupported('This BRC-100 operation is not implemented through this connection.');
  }
  let runtime = await getAuthorizedWallet(origin);
  if (!runtime) {
    if (method === 'waitForAuthentication') {
      if (typeof requestConnection === 'function') await requestConnection(origin);
      runtime = await getAuthorizedWallet(origin);
      if (runtime) return { authenticated: true };
      throw failure(1, 'Wallet authentication was declined or cancelled.', 'authentication-required');
    }
    if (method === 'isAuthenticated') await requestConnection(origin);
    throw failure(1, 'Unlock BendBSV Wallet and connect this site in the extension.', 'authentication-required');
  }
  switch (method) {
    case 'isAuthenticated':
    case 'waitForAuthentication':
      return { authenticated: true };
    case 'getNetwork':
      return { network: runtime.network === 'mainnet' ? 'mainnet' : 'testnet' };
    case 'getHeight': {
      const height = walletNumber(await runtime.getHeight());
      if (height < 1 || height > 0xffffffff) throw failure(1, 'Sync verified headers to read the wallet height.');
      return { height };
      }
    case 'getHeaderForHeight': {
      if (Object.keys(args).length !== 1 || !Number.isSafeInteger(args.height) || args.height < 1 || args.height > 0xffffffff) {
        throw invalid('A positive block height is required.');
      }
      const header = await runtime.getHeaderForHeight(BigInt(args.height));
      if (!header) throw failure(1, 'The verified header is not available in this wallet.');
      return { header: bytesToHex(header) };
    }
    case 'getPublicKey': {
      checkAllowedKeys(args, new Set(['identityKey', 'protocolID', 'keyID', 'counterparty', 'forSelf', 'privileged', 'privilegedReason', 'seekPermission']));
      if (args.seekPermission !== undefined && typeof args.seekPermission !== 'boolean') {
        throw invalid('Invalid seekPermission value.');
      }
      if (args.identityKey === true && !args.privileged) {
        return { publicKey: bytesToHex(runtime.getIdentityKey()) };
      }
      try {
        return await runtime.getPublicKey(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'revealCounterpartyKeyLinkage': {
      checkAllowedKeys(args, new Set(['counterparty', 'verifier', 'privileged', 'privilegedReason']));
      try {
        return await runtime.revealCounterpartyKeyLinkage(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'revealSpecificKeyLinkage': {
      checkAllowedKeys(args, new Set(['counterparty', 'verifier', 'protocolID', 'keyID', 'privileged', 'privilegedReason']));
      try {
        return await runtime.revealSpecificKeyLinkage(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'encrypt': {
      checkAllowedKeys(args, new Set(['plaintext', 'protocolID', 'keyID', 'counterparty', 'privileged', 'privilegedReason', 'seekPermission']));
      checkByteArray(args.plaintext, 'plaintext');
      try {
        return await runtime.encrypt(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'decrypt': {
      checkAllowedKeys(args, new Set(['ciphertext', 'protocolID', 'keyID', 'counterparty', 'privileged', 'privilegedReason', 'seekPermission']));
      checkByteArray(args.ciphertext, 'ciphertext');
      try {
        return await runtime.decrypt(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'createHmac': {
      checkAllowedKeys(args, new Set(['data', 'protocolID', 'keyID', 'counterparty', 'privileged', 'privilegedReason', 'seekPermission']));
      checkByteArray(args.data, 'data');
      try {
        return await runtime.createHmac(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'verifyHmac': {
      checkAllowedKeys(args, new Set(['data', 'hmac', 'protocolID', 'keyID', 'counterparty', 'privileged', 'privilegedReason', 'seekPermission']));
      checkByteArray(args.data, 'data');
      checkByteArray(args.hmac, 'hmac', 32);
      try {
        return await runtime.verifyHmac(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'createSignature': {
      checkAllowedKeys(args, new Set(['data', 'hashToDirectlySign', 'protocolID', 'keyID', 'counterparty', 'privileged', 'privilegedReason', 'seekPermission']));
      const hasData = args.data !== undefined;
      const hasHash = args.hashToDirectlySign !== undefined;
      if (hasData === hasHash) throw invalid('Supply exactly one of data or hashToDirectlySign.');
      if (hasData) checkByteArray(args.data, 'data');
      if (hasHash) checkByteArray(args.hashToDirectlySign, 'hashToDirectlySign', 32);
      try {
        return await runtime.createSignature(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'verifySignature': {
      checkAllowedKeys(args, new Set(['data', 'hashToDirectlyVerify', 'signature', 'protocolID', 'keyID', 'counterparty', 'forSelf', 'privileged', 'privilegedReason', 'seekPermission']));
      const hasData = args.data !== undefined;
      const hasHash = args.hashToDirectlyVerify !== undefined;
      if (hasData === hasHash) throw invalid('Supply exactly one of data or hashToDirectlyVerify.');
      if (hasData) checkByteArray(args.data, 'data');
      if (hasHash) checkByteArray(args.hashToDirectlyVerify, 'hashToDirectlyVerify', 32);
      checkByteArray(args.signature, 'signature');
      try {
        return await runtime.verifySignature(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'discoverByIdentityKey': {
      checkAllowedKeys(args, new Set(['identityKey', 'limit', 'offset', 'seekPermission']));
      if (args.seekPermission !== undefined && typeof args.seekPermission !== 'boolean') {
        throw invalid('Invalid seekPermission value.');
      }
      try {
        return await runtime.discoverByIdentityKey(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'discoverByAttributes': {
      checkAllowedKeys(args, new Set(['attributes', 'limit', 'offset', 'seekPermission']));
      if (args.seekPermission !== undefined && typeof args.seekPermission !== 'boolean') {
        throw invalid('Invalid seekPermission value.');
      }
      try {
        return await runtime.discoverByAttributes(args, origin);
      } catch (error) { mapRuntimeError(error); }
    }
    case 'createAction':
      return createPayment(runtime, origin, paymentRequest(args, runtime.network));
    case 'internalizeAction':
      return importAction(runtime, origin, importRequest(args));
    case 'signAction':
      return signPayment(runtime, origin, signRequest(args));
    case 'abortAction':
      if (Object.keys(args).length !== 1) throw invalid('A reference is required to abort the prepared payment.');
      return abortPayment(runtime, origin, draftReference(args.reference));
    case 'listActions':
      return listActions(runtime, args, origin);
    case 'listOutputs':
      return listOutputs(runtime, args, origin);
    case 'acquireCertificate':
      return certificateForPage(await runtime.acquireCertificate(withCertificateBytes(args), origin));
    case 'listCertificates': {
      const page = await runtime.listCertificates(args, origin);
      return { ...page, certificates: page.certificates.map(certificateForPage) };
    }
    case 'proveCertificate':
      return runtime.proveCertificate({ ...args, certificate: withCertificateBytes(args.certificate) }, origin);
    case 'relinquishCertificate':
      return runtime.relinquishCertificate(args, origin);
    case 'relinquishOutput': {
      const { basket, output } = args;
      if (Object.keys(args).length !== 2 || typeof output !== 'string') throw invalid('Invalid basket release arguments.');
      checkApplicationBasket(basket);
      try {
        return await runtime.relinquishOutput({ origin, basket, output });
      } catch (error) {
        if (error.status === 'bad-argument') throw invalid('Invalid application basket or output.');
        if (error.status === 'permission-denied' || error.status === 'invalid-transition') {
          throw failure(1, 'The basket output is unavailable to this origin.');
        }
        throw error;
      }
    }
  }
}
