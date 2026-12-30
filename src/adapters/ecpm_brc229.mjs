import {
  brc229CheckBasketOrLabel,
  brc229ParseEnvelope,
  brc229PermissionGate,
  brc229Execute,
} from '@bendbsv/core/consumer';

export function createBrc229EcpmModule({
  getOrdinaryRoot,
  getPrivilegedRoot = null,
  authorize = null,
} = {}) {
  function assertNotReservedName(name, kind) {
    const r = brc229CheckBasketOrLabel(name);
    if (r.status !== 'ok' || !r.allowed) {
      const err = new Error(`BRC-229: reserved p ecpm ${kind} rejected`);
      err.code = 'permission_denied';
      throw err;
    }
  }

  return {
    scheme: 'ecpm',

    onRequest({ method, args = {} }) {
      if (typeof args.basket === 'string') assertNotReservedName(args.basket, 'basket');
      if (Array.isArray(args.labels)) {
        for (const l of args.labels) assertNotReservedName(l, 'label');
      }
      if (method !== 'getPublicKey') {
        const err = new Error(`BRC-229: method ${method} is not permitted for p ecpm`);
        err.code = 'permission_denied';
        throw err;
      }
      return args;
    },

    onResponse({ method }) {
      if (method !== 'getPublicKey') {
        const err = new Error(`BRC-229: method ${method} is not permitted for p ecpm`);
        err.code = 'permission_denied';
        throw err;
      }
    },

    parseEnvelope(protocolName) {
      return brc229ParseEnvelope(protocolName);
    },

    async handleRequest({ method = 'getPublicKey', args = {}, originator = '' }) {
      const [securityLevel, protocolName] = Array.isArray(args.protocolID) ? args.protocolID : [255, ''];
      const privileged = Boolean(args.privileged);
      const privilegedReason = args.privilegedReason || '';
      const seekPermission = args.seekPermission !== false;

      let grant = { hasGrant: false, grantIsPrivileged: false, grantIsCanonical: true };
      if (authorize) {
        const parsed = brc229ParseEnvelope(protocolName);
        if (parsed.status !== 'ok') {
          const err = new Error(`BRC-229 envelope invalid: ${parsed.status}`);
          err.code = parsed.status;
          throw err;
        }
        grant = await authorize({
          originator,
          securityLevel,
          canonicalProtocol: `p ecpm ${parsed.logicalProtocolId}`,
          logicalProtocolId: parsed.logicalProtocolId,
          operation: parsed.operation,
          keyID: args.keyID || '',
          counterparty: args.counterparty || 'self',
          privileged,
          privilegedReason,
          seekPermission,
        });
      }

      const gate = brc229PermissionGate({
        securityLevel,
        privileged,
        privilegedReason,
        originator,
        seekPermission,
        hasGrant: Boolean(grant?.hasGrant),
        grantIsPrivileged: Boolean(grant?.grantIsPrivileged),
        grantIsCanonical: grant?.grantIsCanonical !== false,
      });
      if (gate.status !== 'ok' || gate.outcome !== 'granted') {
        const err = new Error(`BRC-229 permission gate denied: ${gate.status === 'ok' ? gate.outcome : gate.status}`);
        err.code = gate.status === 'ok' ? 'permission_denied' : gate.status;
        throw err;
      }

      const root = privileged ? (getPrivilegedRoot ? await getPrivilegedRoot() : null) : await getOrdinaryRoot();
      const res = brc229Execute({
        method,
        securityLevel,
        protocolName,
        keyId: args.keyID || '',
        counterparty: args.counterparty ?? 'self',
        identityKey: Boolean(args.identityKey),
        forSelf: Boolean(args.forSelf),
        privileged,
        privilegedReason,
        originator,
        seekPermission,
        hasGrant: Boolean(grant?.hasGrant),
        grantIsPrivileged: Boolean(grant?.grantIsPrivileged),
        grantIsCanonical: grant?.grantIsCanonical !== false,
        rootPresent: Boolean(root),
        rootIsPrivileged: privileged,
        rootKey: root || new Uint8Array(0),
      });
      if (res.status !== 'ok') {
        const err = new Error(`BRC-229 execution failed: ${res.status}`);
        err.code = res.status;
        throw err;
      }
      return { publicKey: res.publicKey };
    },
  };
}
