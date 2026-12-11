import { reverseHex } from '../src/adapters/net_http.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const queryMethods = new Set(['getNetwork', 'getHeight', 'getHeaderForHeight', 'getPublicKey', 'listOutputs']);
const emptyMethods = new Set(['getVersion', 'isAuthenticated', 'getNetwork', 'getHeight']);
const basketArgs = new Set(['basket', 'limit', 'offset', 'tags', 'tagQueryMode', 'seekPermission', 'includeTags', 'includeLabels', 'includeCustomInstructions']);

export function failure(code, message, kind) {
  return Object.assign(new Error(message), { name: 'WalletError', isError: true, code, kind });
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

function validText(value) {
  return typeof value === 'string' && value.length > 0 && encoder.encode(value).length <= 300;
}

async function listOutputs(runtime, args, origin) {
  if (Object.keys(args).some((key) => !basketArgs.has(key))) {
    throw unsupported('This wallet supports output listing without optional transaction or script attachments.');
  }
  const { basket, limit = 10, offset = 0, tags = [], tagQueryMode = 'any', seekPermission, includeTags, includeLabels, includeCustomInstructions } = args;
  if (includeLabels === true || includeCustomInstructions === true) {
    throw unsupported('This wallet does not return labels or custom instructions with output listings.');
  }
  if ([includeTags, includeLabels, includeCustomInstructions].some((flag) => flag !== undefined && typeof flag !== 'boolean')) {
    throw invalid('Invalid output-list flags.');
  }
  if (!validText(basket) || !Number.isSafeInteger(limit) || limit < 1 || limit > 10000 ||
      !Number.isSafeInteger(offset) || offset < 0 || !Array.isArray(tags) || tags.length > 10000 ||
      !tags.every(validText) || !['any', 'all'].includes(tagQueryMode) ||
      (seekPermission !== undefined && typeof seekPermission !== 'boolean')) {
    throw invalid('Invalid BRC-100 output-list arguments.');
  }
  const result = await runtime.listOutputs({ basket, limit, offset, tags, tagMode: tagQueryMode, origin });
  return {
    totalOutputs: walletNumber(result.total),
    outputs: result.rows.map((row) => ({
      outpoint: reverseHex(bytesToHex(row.txid)) + '.' + row.vout,
      satoshis: walletNumber(row.satoshis),
      spendable: row.spendable,
      ...(includeTags ? { tags: row.tags.map((tag) => decoder.decode(tag)) } : {}),
    })),
  };
}

export async function handleBrc100(request, origin, { version, getAuthorizedWallet, requestConnection }) {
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
  if (method === 'getVersion') return { version };
  if (!queryMethods.has(method) && method !== 'isAuthenticated') throw unsupported('This BRC-100 operation is not implemented.');
  const runtime = await getAuthorizedWallet(origin);
  if (!runtime) {
    if (method === 'isAuthenticated') await requestConnection(origin);
    throw failure(1, 'Unlock BendBSV Wallet and connect this site in the extension.', 'authentication-required');
  }
  switch (method) {
    case 'isAuthenticated':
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
    case 'getPublicKey':
      if (args.identityKey !== true || Object.keys(args).some((key) => !['identityKey', 'seekPermission'].includes(key))) {
        throw unsupported('This wallet supports identity-key retrieval.');
      }
      if (args.seekPermission !== undefined && typeof args.seekPermission !== 'boolean') {
        throw invalid('Invalid seekPermission value.');
      }
      return { publicKey: bytesToHex(runtime.getIdentityKey()) };
    case 'listOutputs':
      return listOutputs(runtime, args, origin);
  }
}
