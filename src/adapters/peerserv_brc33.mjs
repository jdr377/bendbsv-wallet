import {
  brc33ValidateEndpointUrl,
  brc33DecodeSendRequest,
  brc33DecodeListRequest,
  brc33DecodeAckRequest,
  brc33ApplySend,
  brc33ApplyList,
  brc33ApplyAck,
} from '@bendbsv/core/consumer';

export function validateBrc33EndpointUrl(url) {
  return brc33ValidateEndpointUrl(url);
}

/**
 * Live BRC-33 PeerServ Message Relay server backed 100% by pure Bend state transitions.
 * Enforces HTTPS endpoint routing, BRC-103/104 authentication, sender binding,
 * per-recipient inbox isolation, and owner-only post-ack deletion in Bend.
 */
export function createBrc33PeerServRelay({ initialState = new Uint8Array(0) } = {}) {
  let state = initialState instanceof Uint8Array ? initialState.slice() : new Uint8Array(0);

  return {
    exportState() {
      return state.slice();
    },
    handleHttp({ url, authenticated = false, callerIdentityKey = '', body = '' } = {}) {
      const ep = brc33ValidateEndpointUrl(url);
      if (ep.status !== 'ok') {
        return { httpStatus: 400, status: ep.status, bodyJson: JSON.stringify({ status: 'error', code: ep.status }) };
      }
      if (ep.endpoint === 'sendMessage') {
        const r = brc33ApplySend({ authenticated, callerIdentityKey, requestJson: body, state });
        if (r.status !== 'ok') {
          return { httpStatus: r.status === 'auth-failed' ? 401 : 400, status: r.status, bodyJson: JSON.stringify({ status: 'error', code: r.status }) };
        }
        state = r.state;
        return { httpStatus: 200, status: 'ok', endpoint: ep.endpoint, messageId: r.messageId, bodyJson: r.responseJson };
      }
      if (ep.endpoint === 'listMessages') {
        const r = brc33ApplyList({ authenticated, callerIdentityKey, requestJson: body, state });
        if (r.status !== 'ok') {
          return { httpStatus: r.status === 'auth-failed' ? 401 : 400, status: r.status, bodyJson: JSON.stringify({ status: 'error', code: r.status }) };
        }
        return { httpStatus: 200, status: 'ok', endpoint: ep.endpoint, messages: r.messages, bodyJson: r.responseJson };
      }
      const r = brc33ApplyAck({ authenticated, callerIdentityKey, requestJson: body, state });
      if (r.status !== 'ok') {
        return { httpStatus: r.status === 'auth-failed' ? 401 : 400, status: r.status, bodyJson: JSON.stringify({ status: 'error', code: r.status }) };
      }
      state = r.state;
      return { httpStatus: 200, status: 'ok', endpoint: ep.endpoint, deletedCount: r.deletedCount, bodyJson: r.responseJson };
    },
  };
}

/**
 * Live BRC-33 PeerServ client backed by pure Bend URL & request validation.
 */
export function createBrc33PeerServClient({ baseUrl, fetchImpl, callerIdentityKey = '' } = {}) {
  const base = String(baseUrl ?? '').replace(/\/+$/, '');

  async function postEndpoint(path, payloadObj) {
    const url = `${base}/${path}`;
    const ep = brc33ValidateEndpointUrl(url);
    if (ep.status !== 'ok') return ep;
    const body = JSON.stringify(payloadObj);
    const check = path === 'sendMessage'
      ? brc33DecodeSendRequest(body)
      : path === 'listMessages'
        ? brc33DecodeListRequest(body)
        : brc33DecodeAckRequest(body);
    if (check.status !== 'ok') return check;
    const resp = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-auth-identity-key': callerIdentityKey },
      body,
    });
    const text = await resp.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { /* leave null */ }
    return { status: resp.ok ? 'ok' : 'runtime-failed', httpStatus: resp.status, body: parsed, rawBody: text };
  }

  return {
    sendMessage({ recipient, messageBox, body }) {
      return postEndpoint('sendMessage', { message: { recipient, messageBox, body } });
    },
    listMessages({ messageBox }) {
      return postEndpoint('listMessages', { messageBox });
    },
    acknowledgeMessage({ messageIds }) {
      return postEndpoint('acknowledgeMessage', { messageIds });
    },
  };
}
