import {
  brc208CheckDerivationImmutability,
  brc208DeriveProfileFromSeed,
  brc208DeriveProfileFromEntropy,
  brc208DeriveSelfChild,
  brc208CheckReservedRequest,
  brc208AllocateNext,
  brc208DiscoverAccounts,
  brc208ResolveRestore,
} from '@bendbsv/core/consumer';

const toHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

export function createBrc208VaultManager({
  derivation,
  entropy = null,
  seed = null,
  rootKey = null,
} = {}) {
  if (derivation !== 'profile' && derivation !== 'self-child') {
    throw new Error(`BRC-208: unknown vault derivation ${derivation}`);
  }
  const accounts = new Map();
  let highestAllocated = 0;

  function deriveAccount(index) {
    let r;
    if (derivation === 'profile') {
      if (entropy) {
        r = brc208DeriveProfileFromEntropy({ entropy, index });
      } else if (seed) {
        r = brc208DeriveProfileFromSeed({ seed, index });
      } else {
        throw new Error('BRC-208: profile derivation requires entropy or seed');
      }
    } else {
      if (!rootKey) throw new Error('BRC-208: self-child derivation requires rootKey');
      r = brc208DeriveSelfChild({ rootKey, index });
    }
    if (r.status !== 'ok') {
      const err = new Error(`BRC-208 derivation failed: ${r.status}`);
      err.code = r.status;
      throw err;
    }
    return {
      index,
      accountRoot: r.accountRoot,
      identityKeyBytes: r.identityKey,
      identityKey: toHex(r.identityKey),
    };
  }

  const acct0 = deriveAccount(0);
  accounts.set(0, { ...acct0, name: 'Default' });

  return {
    get derivation() { return derivation; },
    get vaultId() { return acct0.identityKey; },
    get highestAllocated() { return highestAllocated; },

    assertDerivation(requested) {
      const r = brc208CheckDerivationImmutability(derivation, requested);
      if (r.status !== 'ok') {
        const err = new Error(`BRC-208 derivation immutability violation: ${derivation} vs ${requested}`);
        err.code = r.status;
        throw err;
      }
      return r.derivation;
    },

    deriveAccount,

    getAccount(index) {
      return accounts.get(index) || null;
    },

    listAccounts() {
      return [...accounts.values()].sort((a, b) => a.index - b.index);
    },

    allocateNext(name = null) {
      const nx = brc208AllocateNext(highestAllocated);
      if (nx.status !== 'ok') {
        const err = new Error(`BRC-208 allocation failed: ${nx.status}`);
        err.code = nx.status;
        throw err;
      }
      const derived = deriveAccount(nx.nextIndex);
      const entry = { ...derived, name: name || `Account ${nx.nextIndex}` };
      accounts.set(nx.nextIndex, entry);
      highestAllocated = nx.nextIndex;
      return entry;
    },

    discover(probes) {
      const r = brc208DiscoverAccounts(probes);
      if (r.status !== 'ok') {
        const err = new Error(`BRC-208 discovery failed: ${r.status}`);
        err.code = r.status;
        throw err;
      }
      for (let i = 1; i <= r.highestUsed; i += 1) {
        if (!accounts.has(i)) {
          accounts.set(i, { ...deriveAccount(i), name: `Account ${i}` });
        }
      }
      if (r.highestUsed > highestAllocated) highestAllocated = r.highestUsed;
      return r;
    },

    guardBrc100Request({
      method,
      protocolName = '',
      counterpartyIsSelf = false,
      counterpartyKey = '',
      activeAccountIndex = 0,
    }) {
      const active = accounts.get(activeAccountIndex) || deriveAccount(activeAccountIndex);
      const r = brc208CheckReservedRequest({
        method,
        protocolName,
        counterpartyIsSelf,
        counterpartyKey,
        activeIdentityKey: active.identityKey,
      });
      if (r.status !== 'ok') {
        const err = new Error(`BRC-208 reserved request refused without prompt: ${r.status}`);
        err.code = r.status;
        err.promptlessRefusal = true;
        throw err;
      }
      return true;
    },
  };
}

export function resolveBrc208Restore(readings) {
  const r = brc208ResolveRestore(readings);
  if (r.status !== 'ok') {
    const err = new Error(`BRC-208 restore resolution failed: ${r.status}`);
    err.code = r.status;
    throw err;
  }
  return r;
}
