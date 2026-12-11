import { failure } from './brc100.mjs';
import { reverseHex } from '../src/adapters/net_http.mjs';

export const paymentReferencePrefix = 'cwi-pay-';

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

  return {
    hasReference(reference, origin) {
      const entry = active.get(reference);
      return Boolean(entry && (origin === undefined || entry.origin === origin));
    },

    list() {
      return [...active.values()].flatMap((entry) => entry.preview ? [entry.preview] : []);
    },

    cancel(origin) {
      for (const entry of active.values()) {
        if (origin === undefined || entry.origin === origin) {
          entry.cancelled = true;
          settle(entry, false);
        }
      }
    },

    async decide(reference, allow) {
      const entry = active.get(reference);
      if (!entry?.preview) throw new Error('This payment is no longer waiting for review.');
      const eligible = allow && await getAuthorizedWallet(entry.origin) === entry.runtime;
      if (!settle(entry, eligible)) throw new Error('This payment is no longer waiting for review.');
    },

    async create(runtime, origin, action, signal) {
      if (!signal || signal.aborted) throw failure(1, 'The dApp payment request is no longer open.');
      if (active.size >= 8 || [...active.values()].some((entry) => entry.origin === origin)) {
        throw failure(1, 'A payment is already waiting for review.');
      }
      const reference = paymentReferencePrefix + crypto.randomUUID();
      const entry = { origin, runtime, complete: null, preview: null, cancelled: false };
      active.set(reference, entry);
      const cancel = () => {
        entry.cancelled = true;
        settle(entry, false);
      };
      signal.addEventListener('abort', cancel, { once: true });
      try {
        const result = await runtime.sendToAddress({
          address: action.address,
          amountSatoshis: BigInt(action.satoshis),
          origin,
          reference,
          peer,
          autoBroadcast: false,
          version: action.version,
          includeAtomicBeef: !action.returnTXIDOnly,
          async reviewPayment({ fee }) {
            const currentWallet = await getAuthorizedWallet(origin);
            if (entry.cancelled || currentWallet !== runtime) return false;
            return new Promise((resolve) => {
              entry.complete = resolve;
              entry.preview = {
                reference, origin, address: action.address, satoshis: action.satoshis,
                fee: fee.toString(), description: action.description, outputDescription: action.outputDescription,
              };
            });
          },
        });
        onQueued(runtime);
        return {
          txid: reverseHex(result.txidHex),
          ...(result.atomicBeef ? { tx: Array.from(result.atomicBeef) } : {}),
        };
      } catch (error) {
        if (error.status === 'insufficient-funds') throw failure(7, 'The wallet has insufficient spendable funds.');
        if (error.status === 'permission-denied') throw failure(1, 'The payment was not approved.');
        if (['missing-dependency', 'untrusted-anchor'].includes(error.status)) {
          throw failure(1, 'The wallet needs verified funding proofs to make this payment.');
        }
        throw error;
      } finally {
        signal.removeEventListener('abort', cancel);
        active.delete(reference);
      }
    },
  };
}
