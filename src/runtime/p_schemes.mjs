import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

function unwrapScheme(res, context) {
  if (!res || res.status !== 'ok') {
    throw new WalletError(res?.status ?? 'runtime-failed', context);
  }
  return res;
}

/** BRC-65: Canonical UTF-8 trim + lowercase action label normalization via Bend OP 83. */
export function normalizeActionLabel(label) {
  return unwrapScheme(consumer.brc65NormalizeLabel(label), 'brc65NormalizeLabel').normalized;
}

/** BRC-98 / BRC-99 / BRC-111: Classify a protocol, basket, or label identifier via Bend OP 83. */
export function classifyPScheme(namespace, raw) {
  return unwrapScheme(consumer.pSchemeClassify(namespace, raw), `pSchemeClassify(${namespace})`);
}

/** BRC-98: Parse a composite invoice string such as `2-p 222 xxxxx-kkkkk` via Bend OP 83. */
export function parseBrc98Invoice(raw) {
  return unwrapScheme(consumer.brc98ParseInvoice(raw), 'brc98ParseInvoice');
}

/** BRC-98: Evaluate a protocol permission request against locally installed protocol modules via Bend OP 83. */
export function evaluatePProtocol({ level, protocolName, keyId, counterparty = 'self', rules = [] }) {
  return unwrapScheme(
    consumer.brc98EvaluateProtocol({ level, protocolName, keyId, counterparty, rules }),
    'brc98EvaluateProtocol',
  );
}

/** BRC-99: Evaluate a basket permission request against locally installed basket modules via Bend OP 83. */
export function evaluatePBasket({
  basket,
  lockingScript = new Uint8Array(0),
  assetCount = 1,
  satoshis = 0n,
  counterparty = 'self',
  rules = [],
}) {
  return unwrapScheme(
    consumer.brc99EvaluateBasket({ basket, lockingScript, assetCount, satoshis, counterparty, rules }),
    'brc99EvaluateBasket',
  );
}

/** BRC-111: Evaluate a label create/query permission request against locally installed label modules via Bend OP 83. */
export function evaluatePLabel({ label, operation = 'create', rules = [] }) {
  return unwrapScheme(
    consumer.brc111EvaluateLabel({ label, operation, rules }),
    'brc111EvaluateLabel',
  );
}

/** BRC-111: Apply optional installed-module query filtering/transformation over action rows via Bend OP 83. */
export function applyPLabelQuery({ label, rules = [], rows = [] }) {
  return unwrapScheme(
    consumer.brc111ApplyLabelQuery({ label, rules, rows }),
    'brc111ApplyLabelQuery',
  ).rows;
}

/** BRC-65 / BRC-114 / BRC-111: Unified pure-Bend action query, transform & signed pagination via Bend OP 83 sub-op 7. */
export function queryActionsWithPLabels({
  labels = [],
  labelQueryMode = 'any',
  limit = 10,
  offset = 0,
  rules = [],
  rows = [],
} = {}) {
  return unwrapScheme(
    consumer.brc111QueryActions({ labels, labelQueryMode, limit, offset, rules, rows }),
    'brc111QueryActions',
  );
}
