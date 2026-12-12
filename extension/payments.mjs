import { failure } from './brc100.mjs';
import { reverseHex } from '../src/adapters/net_http.mjs';

export const paymentReferencePrefix = 'cwi-pay-';

function newDraftReference() {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18))));
}

function signedResult(result) {
  return { txid: reverseHex(result.txidHex), ...(result.atomicBeef ? { tx: Array.from(result.atomicBeef) } : {}) };
}

export function createPaymentRequests({ peer, getAuthorizedWallet, onQueued }) {
  const active = new Map();

  function settle(entry, allow) {
    const complete = entry.complete;
    if (!complete) return false;
    entry.complete = null;
    entry.preview = null;
    complete(allow);
    return true;
  }

  function cancelEntry(entry) {
    entry.cancelled = true;
    settle(entry, false);
  }

  async function run(runtime, origin, reference, phase, signal, operation) {
    if (!signal || signal.aborted) throw failure(1, 'The dApp payment request is no longer open.');
    if (active.size >= 8 || [...active.values()].some((entry) => entry.origin === origin) || active.has(reference)) {
      throw failure(1, 'A payment is already waiting for review.');
    }
    const entry = { origin, runtime, phase, complete: null, preview: null, cancelled: false };
    active.set(reference, entry);
    const cancel = () => cancelEntry(entry);
    signal.addEventListener('abort', cancel, { once: true });
    async function review({ address, description, outputDescription, outputs, satoshis, fee, callerSatoshis, txid }) {
      const currentWallet = await getAuthorizedWallet(origin);
      if (entry.cancelled || currentWallet !== runtime) return false;
      return new Promise((resolve) => {
        entry.complete = resolve;
        entry.preview = {
          reference, origin, address, txid, satoshis: satoshis?.toString(), fee: fee?.toString(),
          description, outputDescription, outputs, phase,
          ...(callerSatoshis === undefined ? {} : { callerSatoshis: callerSatoshis.toString() }),
        };
      });
    }
    try {
      return await operation(review);
    } catch (error) {
      if (phase === 'import') {
        if (error.status === 'permission-denied') throw failure(1, 'The transaction import was not approved.');
        if (error.status === 'brc29-mismatch') throw failure(6, 'The wallet payment does not match the supplied remittance.');
        if (['invalid-receipt', 'script-invalid', 'untrusted-anchor', 'missing-dependency'].includes(error.status)) {
          throw failure(4, 'The wallet could not verify the transaction proofs.');
        }
      }
      if (error.status === 'insufficient-funds') throw failure(7, 'The wallet has insufficient spendable funds.');
      if (error.status === 'permission-denied') throw failure(1, 'The payment was not approved.');
      if (error.status === 'unknown-reference') throw failure(1, 'The prepared payment is unavailable.');
      if (error.status === 'bad-argument') throw failure(6, error.message);
      if (error.status === 'script-invalid') throw failure(4, 'The transaction unlocking script failed verification.');
      if (error.status === 'outpoint-not-spendable') throw failure(1, 'A payment input is no longer spendable.');
      if (['missing-dependency', 'untrusted-anchor'].includes(error.status)) {
        throw failure(1, 'The wallet needs verified funding proofs to make this payment.');
      }
      throw error;
    } finally {
      signal.removeEventListener('abort', cancel);
      active.delete(reference);
    }
  }

  return {
    hasReference(reference, origin, phase) {
      const entry = active.get(reference);
      return Boolean(entry && !entry.cancelled && (origin === undefined || entry.origin === origin) && (phase === undefined || phase === entry.phase));
    },

    list() {
      return [...active.values()].flatMap((entry) => entry.preview ? [entry.preview] : []);
    },

    cancel(origin) {
      for (const entry of active.values()) {
        if (origin === undefined || entry.origin === origin) cancelEntry(entry);
      }
    },

    async decide(reference, allow) {
      const entry = active.get(reference);
      if (!entry?.preview) throw new Error('This payment is no longer waiting for review.');
      const eligible = allow && await getAuthorizedWallet(entry.origin) === entry.runtime;
      if (!settle(entry, eligible)) throw new Error('This payment is no longer waiting for review.');
    },

    create(runtime, origin, action, signal) {
      const reference = action.defer ? newDraftReference() : paymentReferencePrefix + crypto.randomUUID();
      return run(runtime, origin, reference, action.defer ? 'prepare' : 'sign', signal, async (review) => {
        const result = await runtime.createPayment({
          ...action, origin, reference, peer, reviewPayment: review, includeAtomicBeef: !action.returnTXIDOnly,
        });
        if (action.defer) {
          return { signableTransaction: { reference: result.reference, tx: Array.from(result.atomicBeef) } };
        }
        onQueued(runtime);
        return signedResult(result);
      });
    },

    sign(runtime, origin, { reference, callerSpends, returnTXIDOnly }, signal) {
      return run(runtime, origin, reference, 'sign', signal, async (review) => {
        const result = await runtime.signPreparedSend({
          reference, origin, reviewPayment: review, includeAtomicBeef: !returnTXIDOnly, callerSpends,
        });
        onQueued(runtime);
        return signedResult(result);
      });
    },

    importAction(runtime, origin, action, signal) {
      const reference = crypto.randomUUID();
      return run(runtime, origin, reference, 'import', signal, async (review) => {
        await runtime.internalizeAction({
          atomicBeef: action.atomicBeef, outputs: action.outputs, origin, reference,
          description: action.description, labels: action.labels,
          reviewImport: ({ txidHex, outputs }) => review({
            description: action.description, txid: reverseHex(txidHex),
            outputs: outputs.map((row) => ({ ...row, satoshis: row.satoshis.toString() })),
          }),
        });
        return { accepted: true };
      });
    },

    async abort(runtime, origin, reference) {
      const entry = active.get(reference);
      if (entry?.origin === origin || (entry && origin === runtime.defaultOrigin)) cancelEntry(entry);
      try {
        await runtime.abortPreparedSend({ reference, origin });
      } catch (error) {
        if (error.status !== 'unknown-reference') throw error;
        throw failure(8, 'The prepared payment is unavailable to abort.');
      }
      return { aborted: true };
    },
  };
}
