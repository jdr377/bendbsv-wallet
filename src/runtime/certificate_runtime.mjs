import * as core from '@bendbsv/core/wallet';
import { CasConflictError, WalletError } from './wallet_runtime.mjs';

const storageKey = 'certificatesV1';
const fromHex = str => Uint8Array.from(str.match(/../g) ?? [], s => Number.parseInt(s, 16));
const id = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(value)) {
    throw new WalletError('bad-argument', 'invalid certificate type or serial');
  }
  return value;
};
const toHex = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
const sec = hex => {
  if (typeof hex !== 'string' || !/^0[23][a-f0-9]{64}$/i.test(hex)) {
    throw new WalletError('bad-argument', 'invalid certificate identity key');
  }
  return fromHex(hex);
};
const ok = (result, method) => {
  if (result?.status !== 'ok') throw new WalletError(result?.status ?? 'missing-dependency', method);
  return result;
};

function storageRows(metadata) {
  const rows = metadata?.[storageKey] ?? [];
  if (!Array.isArray(rows)) throw new WalletError('invalid-format', 'invalid certificate store');
  return rows;
}

function sameIdentifier(a, b) {
  return a.certifier === b.certifier && a.serialNumber === b.serialNumber;
}

function present(row, certificate) {
  return { ...certificate, certificateBinary: fromHex(row.core) };
}

export class CertificateRuntime {
  constructor(runtime, policy) {
    this.wallet = runtime;
    this.policy = policy;
  }

  binary(certificate) {
    if (certificate.certificateBinary instanceof Uint8Array) {
      return certificate.certificateBinary.slice();
    }
    return ok(core.certificates?.serialize(certificate), 'serialize BRC-52 certificate').binary;
  }

  inspect(binary) {
    return ok(core.certificates?.inspect(binary), 'inspect BRC-52 certificate').certificate;
  }

  custody(operation, inputs) {
    return ok(this.wallet.keys.certificateOperation?.(operation, inputs), operation);
  }

  async approve(action, origin, scope) {
    if (typeof origin !== 'string' || !origin.length || typeof this.policy?.authorize !== 'function') {
      throw new WalletError('permission-denied', 'certificate-specific authorization required');
    }
    const request = Object.freeze({ ...scope, action, origin });
    if (await this.policy.authorize(request) !== 'authorized') {
      throw new WalletError('permission-denied', action);
    }
    const certType = scope.type ?? (Array.isArray(scope.types) ? scope.types[0] : undefined);
    const verifier = scope.verifier ?? scope.certifier ?? (Array.isArray(scope.certifiers) ? scope.certifiers[0] : undefined);
    await this.wallet._requireApproval({
      ...request,
      method: action,
      ...(certType !== undefined ? { certType } : {}),
      ...(verifier !== undefined ? { verifier } : {}),
    });
  }

  async revocation(certificate) {
    if (typeof this.policy?.revocation !== 'function') {
      throw new WalletError('missing-dependency', 'no authenticated certificate revocation source');
    }
    const { type, certifier, revocationOutpoint } = certificate;
    return this.policy.revocation(Object.freeze({ type, certifier, revocationOutpoint }));
  }

  async update(change) {
    for (let attempt = 0; attempt < 4; ++attempt) {
      const snapshot = await this.wallet.store.load();
      const next = change(storageRows(snapshot.metadata));
      if (next == null) return;
      const metadata = { ...snapshot.metadata, [storageKey]: next };
      try {
        await this.wallet.store.commitCas(snapshot.version, snapshot.stateBytes, [], metadata);
        return;
      } catch (error) {
        if (!(error instanceof CasConflictError) || attempt === 3) throw error;
      }
    }
  }

  async add(row) {
    await this.update(rows => {
      const current = rows.find(item => sameIdentifier(item, row));
      if (!current) return [...rows, row];
      if (current.core === row.core && current.envelope === row.envelope && current.revealer === row.revealer) return null;
      throw new WalletError('invalid-transition', 'certificate serial is already stored for this issuer');
    });
  }

  assertExpected(certificate, { type, certifier }) {
    if (certificate.type !== type || certificate.certifier !== certifier ||
        certificate.subject !== toHex(this.wallet.keys.identityPub)) {
      throw new WalletError('auth-failed', 'certificate type, issuer or subject does not match');
    }
  }

  assertNoPrivileged(args) {
    if (args.privileged || args.privilegedReason != null) {
      throw new WalletError('unsupported', 'privileged certificate custody is unavailable');
    }
  }

  async acquireCertificate(input, origin) {
    const args = structuredClone(input);
    this.assertNoPrivileged(args);
    const certifier = toHex(sec(args.certifier));
    const { acquisitionProtocol, fields } = args;
    const type = id(args.type);
    if (!['direct', 'issuance'].includes(acquisitionProtocol) || !fields || typeof fields !== 'object' || Array.isArray(fields)) {
      throw new WalletError('bad-argument', 'invalid certificate acquisition');
    }
    const scope = { type, certifier, acquisitionProtocol, fields: Object.freeze(Object.keys(fields)) };
    if (acquisitionProtocol === 'direct') scope.revealer = args.keyringRevealer;
    else {
      if (typeof args.certifierUrl !== 'string' || !args.certifierUrl.length) {
        throw new WalletError('bad-argument', 'missing certificate issuer URL');
      }
      scope.certifierUrl = args.certifierUrl;
    }
    await this.approve('acquireCertificate', origin, scope);
    const acquired = acquisitionProtocol === 'direct'
      ? await this.direct(args, certifier, origin)
      : await this.issue(args, certifier, origin);
    await this.add(acquired.row);
    return present(acquired.row, acquired.certificate);
  }

  async direct(args, certifier, origin) {
    if (typeof this.policy?.authenticateRevealer !== 'function') {
      throw new WalletError('missing-dependency', 'no authenticated keyring revealer');
    }
    const revealer = sec(args.keyringRevealer === 'certifier' ? certifier : args.keyringRevealer);
    const binary = this.binary({ ...args, subject: toHex(this.wallet.keys.identityPub), certifier });
    const certificate = this.inspect(binary);
    this.assertExpected(certificate, { ...args, certifier });
    const signedFields = Object.keys(certificate.fields);
    if (signedFields.length !== Object.keys(args.fields).length ||
        signedFields.some(name => !Object.hasOwn(args.fields, name) || certificate.fields[name] !== args.fields[name]) ||
        (args.serialNumber != null && args.serialNumber !== certificate.serialNumber) ||
        (args.revocationOutpoint != null && args.revocationOutpoint !== certificate.revocationOutpoint) ||
        (args.signature != null && args.signature.toLowerCase() !== certificate.signature)) {
      throw new WalletError('auth-failed', 'direct certificate metadata does not match the signed core');
    }
    const identity = await this.policy.authenticateRevealer({
      origin, revealer: toHex(revealer), certificate: structuredClone(certificate), signedCore: binary.slice(),
    });
    const authenticatedRevealer = sec(identity);
    const result = this.custody('direct', {
      binary, masterKeyring: args.keyringForSubject, revealer, authenticatedRevealer,
      revocation: await this.revocation(certificate),
    });
    if (core.certificates?.brc53CreationResponseCore) {
      ok(core.certificates.brc53CreationResponseCore(result.envelope), 'brc53CreationResponseCore');
    }
    return { certificate, row: { type: certificate.type, certifier, serialNumber: certificate.serialNumber,
      core: toHex(binary), envelope: toHex(result.envelope), revealer: toHex(revealer) } };
  }

  async issue(args, certifier, origin) {
    if (typeof this.policy?.issue !== 'function') {
      throw new WalletError('missing-dependency', 'no authenticated certificate issuer transport');
    }
    const salt = this.wallet.entropy.randomBytes(16);
    const issuer = sec(certifier);
    const fields = Object.entries(args.fields).map(([name, plaintext]) => ({
      name, plaintext, key: this.wallet.entropy.randomBytes(32), iv: this.wallet.entropy.randomBytes(32),
      wrapIv: this.wallet.entropy.randomBytes(32),
    }));
    const prepared = this.custody('prepare', { type: Uint8Array.from(atob(args.type), c => c.charCodeAt(0)), issuer, salt, fields });
    // The transport must return the identity authenticated for this exact response.
    const response = await this.policy.issue({ origin, url: args.certifierUrl, issuer: certifier,
      request: structuredClone(prepared.request) });
    const binary = this.binary(response.certificate);
    const certificate = this.inspect(binary);
    const result = this.custody('complete', {
      binary, pending: prepared.pending, authenticatedIssuer: sec(response.authenticatedIssuer),
      serverNonce: response.serverNonce, revocation: await this.revocation(certificate),
    });
    if (core.certificates?.brc53CreationResponseCore) {
      ok(core.certificates.brc53CreationResponseCore(result.envelope), 'brc53CreationResponseCore');
    }
    return { certificate, row: { type: certificate.type, certifier, serialNumber: certificate.serialNumber,
      core: toHex(binary), envelope: toHex(result.envelope), revealer: certifier } };
  }

  async listCertificates(input, origin) {
    const args = structuredClone(input);
    this.assertNoPrivileged(args);
    const { types, limit = 10, offset = 0 } = args;
    if (!Array.isArray(args.certifiers) || !Array.isArray(types) || !Number.isInteger(limit) || limit < 1 || limit > 10000 ||
        !Number.isInteger(offset) || offset < 0 || offset > 0xffffffff) {
      throw new WalletError('bad-argument', 'invalid certificate query');
    }
    const certifiers = args.certifiers.map(key => toHex(sec(key)));
    await this.approve('listCertificates', origin, { certifiers: Object.freeze(certifiers), types: Object.freeze(types.map(id)) });
    const snapshot = await this.wallet.store.load();
    const matched = storageRows(snapshot.metadata).filter(row => certifiers.includes(row.certifier) && types.includes(row.type));
    return { totalCertificates: matched.length, certificates: matched.slice(offset, offset + limit)
      .map(row => present(row, this.inspect(fromHex(row.core)))) };
  }

  async proveCertificate(input, origin) {
    const args = structuredClone(input);
    this.assertNoPrivileged(args);
    const binary = this.binary(args.certificate);
    const certificate = this.inspect(binary);
    const verifier = sec(args.verifier);
    if (!Array.isArray(args.fieldsToReveal)) throw new WalletError('bad-argument', 'invalid fieldsToReveal');
    const names = Object.freeze(args.fieldsToReveal);
    const snap = await this.wallet.store.load();
    const row = storageRows(snap.metadata).find(candidate => candidate.core === toHex(binary));
    if (!row) throw new WalletError('invalid-transition', 'signed certificate is not stored');
    const scope = { type: certificate.type, certifier: certificate.certifier,
      serialNumber: certificate.serialNumber, subject: certificate.subject, verifier: toHex(verifier), fields: names };
    await this.approve('proveCertificate', origin, scope);
    const revocation = await this.revocation(certificate);
    const result = this.custody('disclose', {
      binary, envelope: fromHex(row.envelope), revealer: fromHex(row.revealer), verifier, origin,
      fields: names.map(name => ({ name, iv: this.wallet.entropy.randomBytes(32) })),
      grant: { origin, binary, verifier, fields: names }, revocation,
    });
    if (core.certificates?.brc53CheckProofKeyring) {
      ok(core.certificates.brc53CheckProofKeyring({
        binary, verifierKeyring: result.keyringForVerifier, fieldsToReveal: [...names],
      }), 'brc53CheckProofKeyring');
    }
    if ((await this.wallet.store.load()).version !== snap.version) {
      throw new WalletError('invalid-transition', 'wallet changed while authorizing certificate disclosure');
    }
    return { keyringForVerifier: result.keyringForVerifier };
  }

  async relinquishCertificate(input, origin) {
    const args = structuredClone(input);
    const identifier = { type: id(args.type), serialNumber: id(args.serialNumber), certifier: toHex(sec(args.certifier)) };
    await this.approve('relinquishCertificate', origin, identifier);
    await this.update(rows => {
      if (core.certificates?.brc66RelinquishCertificateStore) {
        const res = core.certificates.brc66RelinquishCertificateStore({
          store: rows,
          certifier: identifier.certifier,
          serialNumber: identifier.serialNumber,
          type: identifier.type,
        });
        if (res.status !== 'ok') {
          throw new WalletError(res.status === 'invalid-transition' ? 'invalid-transition' : res.status,
            res.status === 'invalid-transition' ? 'ERR_CERTIFICATE_NOT_FOUND: certificate does not exist' : 'relinquishCertificate');
        }
        const keep = new Set(res.remaining.map(r => `${r.certifier}|${r.serialNumber}|${r.type}`));
        return rows.filter(row => keep.has(`${row.certifier}|${row.serialNumber}|${row.type}`));
      }
      const remaining = rows.filter(row => !(sameIdentifier(row, identifier) && row.type === identifier.type));
      if (remaining.length === rows.length) {
        throw new WalletError('invalid-transition', 'certificate does not exist');
      }
      return remaining;
    });
    return { relinquished: true };
  }
}
