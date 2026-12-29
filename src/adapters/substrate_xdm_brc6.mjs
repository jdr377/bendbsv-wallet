// BRC-6 XDM (postMessage) Wallet Communications Substrate.
// Parent-page wallet handler + child-application client speaking exact
// `{ type: 'CWI', ... }` envelopes, with every admission, drop, unknown-call
// error reply, and exclusive-vs-malformed binding check delegated to pure Bend.

import crypto from 'node:crypto';
import {
  brc56CallCodeOfName,
  brc56CallNameOfCode,
  brc56ValidateError,
  brc6ValidateXdmAppResponse,
  brc6ValidateXdmWalletRequest,
} from '@bendbsv/core/consumer';

function strField(v) {
  return typeof v === 'string' ? v : '';
}

function validatedErrorReply(id, code, description) {
  const c = String(code || 'ERR_WALLET');
  const d = String(description || 'Wallet request failed.');
  const chk = brc56ValidateError({ status: 'error', code: c, description: d });
  if (chk.status === 'ok' && chk.valid) {
    return { type: 'CWI', status: 'error', id, code: c, description: d };
  }
  return { type: 'CWI', status: 'error', id, code: 'ERR_WALLET', description: 'Wallet request failed.' };
}

/**
 * Parent-page BRC-6 XDM wallet message listener (`window.addEventListener('message', handler)`).
 *
 * Uses DOM `event.isTrusted` and `event.origin` (never payload fields) to gate
 * every message through Bend's `brc6ValidateXdmWalletRequest`.
 */
export function createBrc6XdmWalletHandler({ dispatch, allowedOrigins = null }) {
  if (typeof dispatch !== 'function') {
    throw new TypeError('createBrc6XdmWalletHandler requires a dispatch(method, params, origin) function');
  }
  return async function onXdmMessage(event) {
    const data = event?.data;
    if (!data || typeof data !== 'object') return { action: 'dropped', decision: 'drop-wrong-type' };
    const origin = strField(event?.origin);
    const id = strField(data.id);
    const call = strField(data.call);

    const gate = brc6ValidateXdmWalletRequest({
      type: strField(data.type),
      isTrusted: event?.isTrusted === true,
      isInvocation: data.isInvocation === true,
      id,
      call,
      origin,
    });
    if (gate.status !== 'ok') return { action: 'dropped', decision: 'drop-invalid' };

    if (gate.decision === 'reply-unknown-call') {
      const reply = validatedErrorReply(id, 'ERR_UNKNOWN_CALL', `Unsupported BRC-100 call: ${call}`);
      event.source?.postMessage(reply, origin);
      return { action: 'replied-error', decision: gate.decision, reply };
    }
    if (gate.decision !== 'dispatch') {
      return { action: 'dropped', decision: gate.decision };
    }
    if (allowedOrigins && !allowedOrigins(origin)) {
      const reply = validatedErrorReply(id, 'ERR_ORIGIN_FORBIDDEN', 'Origin is not permitted to access this wallet.');
      event.source?.postMessage(reply, origin);
      return { action: 'replied-error', decision: 'origin-forbidden', reply };
    }

    const nameRes = brc56CallNameOfCode(gate.callCode);
    if (nameRes.status !== 'ok') {
      const reply = validatedErrorReply(id, 'ERR_UNKNOWN_CALL', 'Unsupported BRC-100 call.');
      event.source?.postMessage(reply, origin);
      return { action: 'replied-error', decision: 'reply-unknown-call', reply };
    }

    try {
      const params = data.params && typeof data.params === 'object' && !Array.isArray(data.params) ? data.params : {};
      const result = await dispatch(nameRes.name, params, origin);
      const reply = { type: 'CWI', id, result };
      event.source?.postMessage(reply, origin);
      return { action: 'replied-ok', decision: 'dispatch', reply };
    } catch (error) {
      const code = error?.code !== undefined ? String(error.code) : 'ERR_WALLET_CALL';
      const desc = error?.description || error?.message || 'Wallet operation failed.';
      const reply = validatedErrorReply(id, code, desc);
      event.source?.postMessage(reply, origin);
      return { action: 'replied-error', decision: 'dispatch-error', reply };
    }
  };
}

/**
 * Child-application BRC-6 XDM client.
 *
 * Emits `{ type: 'CWI', isInvocation: true, id, call, params }` and gates every
 * inbound event through Bend's `brc6ValidateXdmAppResponse`.
 */
export function createBrc6XdmAppClient({
  postMessage,
  addListener,
  removeListener,
  targetOrigin = '*',
  idGenerator = () => crypto.randomUUID(),
}) {
  if (typeof postMessage !== 'function' || typeof addListener !== 'function' || typeof removeListener !== 'function') {
    throw new TypeError('createBrc6XdmAppClient requires postMessage, addListener, and removeListener');
  }
  return {
    invoke(call, params = {}) {
      const codeRes = brc56CallCodeOfName(String(call || ''));
      if (codeRes.status !== 'ok') {
        return Promise.reject(Object.assign(new Error(`Unsupported BRC-100 call: ${call}`), { code: 'ERR_UNKNOWN_CALL' }));
      }
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        return Promise.reject(Object.assign(new Error('BRC-6 params must be an object.'), { code: 'ERR_INVALID_PARAMS' }));
      }
      const id = String(idGenerator());
      return new Promise((resolve, reject) => {
        const listener = (event) => {
          const data = event?.data;
          if (!data || typeof data !== 'object') return;
          const resultPresent = Object.hasOwn(data, 'result') && data.result !== undefined;
          const binding = brc6ValidateXdmAppResponse({
            expectedId: id,
            type: strField(data.type),
            isInvocation: data.isInvocation === true,
            isTrusted: event?.isTrusted === true,
            id: strField(data.id),
            status: strField(data.status),
            code: data.code !== undefined && data.code !== null ? String(data.code) : '',
            description: strField(data.description),
            resultPresent,
          });
          if (binding.status !== 'ok') return;
          // Drop wrong-type, echoed invocations, untrusted events, and mismatched IDs
          if (
            binding.binding === 'wrong-type' ||
            binding.binding === 'echo' ||
            binding.binding === 'untrusted' ||
            binding.binding === 'id-mismatch'
          ) {
            return;
          }
          removeListener(listener);
          if (binding.binding === 'exclusive' || binding.binding === 'malformed') {
            reject(Object.assign(new Error(`Malformed BRC-6 wallet response: ${binding.binding}`), {
              code: 'ERR_MALFORMED_RESPONSE',
              binding: binding.binding,
            }));
            return;
          }
          if (data.status === 'error') {
            const err = new Error(data.description || 'Wallet returned an error.');
            err.code = data.code;
            err.status = 'error';
            err.description = data.description;
            reject(err);
            return;
          }
          resolve(data.result);
        };
        addListener(listener);
        postMessage({ type: 'CWI', isInvocation: true, id, call, params }, targetOrigin);
      });
    },
  };
}
