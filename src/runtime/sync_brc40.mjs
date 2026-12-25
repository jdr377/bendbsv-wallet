/**
 * BRC-40 User Wallet Data Synchronization (Producer + Consumer) backed authoritatively
 * by Bend (`@bendbsv/core/consumer` OP_WALLET_DATA = 79 sub-ops 7..9).
 *
 * Pure protocol transitions enforced in Bend:
 *   - Exact 12-entity request offset ordering (`brc40ValidateOffsets`).
 *   - Consumer cursor validation, calendar-true RFC 3339 timestamps, cycle completion,
 *     and watermark/count advancement (`brc40AdvanceCycle`).
 *   - Producer-to-local numeric ID mapping consistency (`brc40IdMapAdvance`).
 *
 * Host obligations handled here:
 *   - Single-user isolation by `identityKey`, inclusive `updated_at >= since` filtering,
 *     `maxItems`/`maxRoughSize` chunk bounding, `null` omission/rejection, and atomic
 *     per-chunk merge + cursor persistence.
 */
import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

export const BRC40_ENTITY_ORDER = Object.freeze([
  'provenTx', 'outputBasket', 'outputTag', 'txLabel',
  'transaction', 'output', 'txLabelMap', 'outputTagMap',
  'certificate', 'certificateField', 'commission', 'provenTxReq',
]);

const PK_FIELD = Object.freeze({
  provenTx: 'provenTxId',
  outputBasket: 'basketId',
  outputTag: 'outputTagId',
  txLabel: 'txLabelId',
  transaction: 'transactionId',
  output: 'outputId',
  txLabelMap: null,
  outputTagMap: null,
  certificate: 'certificateId',
  certificateField: null,
  commission: 'commissionId',
  provenTxReq: 'provenTxReqId',
});

function assertNoNulls(value, path = '$') {
  if (value === null) {
    throw new WalletError('invalid-format', `BRC-40 forbids null values (found at ${path})`);
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) assertNoNulls(value[i], `${path}[${i}]`);
  } else if (typeof value === 'object' && value !== undefined) {
    for (const [k, v] of Object.entries(value)) assertNoNulls(v, `${path}.${k}`);
  }
}

function stripUndefined(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/**
 * In-memory BRC-40 Producer serving chunked, resumable, single-user-isolated sync chunks.
 */
export function createBrc40SyncProducer({
  storageIdentityKey,
  usersByIdentityKey = {},
  bend = consumer,
} = {}) {
  if (typeof storageIdentityKey !== 'string' || !storageIdentityKey) {
    throw new WalletError('bad-argument', 'storageIdentityKey is required');
  }

  return {
    storageIdentityKey,

    getSyncChunk(request) {
      if (!request || typeof request !== 'object') {
        throw new WalletError('bad-argument', 'BRC-40 request must be an object');
      }
      assertNoNulls(request, 'request');
      if (request.fromStorageIdentityKey !== storageIdentityKey) {
        throw new WalletError('invalid-format', 'fromStorageIdentityKey mismatch');
      }
      if (!Array.isArray(request.offsets)) {
        throw new WalletError('invalid-format', 'request.offsets must be an array');
      }
      const names = request.offsets.map((o) => o?.name);
      const ord = bend.brc40ValidateOffsets(names);
      if (ord.status !== 'ok') {
        throw new WalletError(ord.status, `BRC-40 offsets order rejected by Bend (${ord.status})`);
      }
      if (request.since !== undefined) {
        const tsCheck = bend.brc40AdvanceCycle({
          since: request.since,
          counts: Array(12).fill(0),
          entityEmptyStates: Array(12).fill(true),
        });
        if (tsCheck.status !== 'ok') {
          throw new WalletError(tsCheck.status, `BRC-40 request.since rejected by Bend (${tsCheck.status})`);
        }
      }

      const maxItems = request.maxItems ?? 1000;
      const maxRoughSize = request.maxRoughSize ?? 1_000_000;
      const dataset = usersByIdentityKey[request.identityKey];
      const chunk = {
        fromStorageIdentityKey: storageIdentityKey,
        toStorageIdentityKey: request.toStorageIdentityKey,
        userIdentityKey: request.identityKey,
      };
      if (dataset?.user) chunk.user = stripUndefined(dataset.user);

      let itemsEmitted = 0;
      let roughSize = 0;
      for (let i = 0; i < BRC40_ENTITY_ORDER.length; i++) {
        const name = BRC40_ENTITY_ORDER[i];
        const offset = request.offsets[i].offset;
        const rows = (dataset?.entities?.[name] ?? [])
          .filter((r) => request.since === undefined || r.updated_at >= request.since)
          .sort((a, b) => (a.updated_at < b.updated_at ? -1 : a.updated_at > b.updated_at ? 1 : 0));

        const slice = [];
        for (let idx = offset; idx < rows.length; idx++) {
          if (itemsEmitted >= maxItems) break;
          const row = stripUndefined(rows[idx]);
          const sz = JSON.stringify(row).length;
          if (itemsEmitted > 0 && roughSize + sz > maxRoughSize) break;
          slice.push(row);
          itemsEmitted++;
          roughSize += sz;
        }
        chunk[name] = slice;
      }
      return chunk;
    },
  };
}

/**
 * BRC-40 Consumer managing per-(remote, identityKey) sync state, ID map, and Bend-gated cursor transitions.
 */
export function createBrc40SyncConsumer({
  storageIdentityKey,
  identityKey,
  remoteStorageIdentityKey,
  bend = consumer,
} = {}) {
  let state = {
    since: null,
    counts: Array(12).fill(0),
    cycleMaxUpdated: null,
    idMaps: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, new Map()])),
    nextLocalId: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, 1n])),
    merged: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, new Map()])),
  };

  function buildRequest({ maxItems = 1000, maxRoughSize = 1_000_000 } = {}) {
    const req = {
      fromStorageIdentityKey: remoteStorageIdentityKey,
      toStorageIdentityKey: storageIdentityKey,
      identityKey,
      maxRoughSize,
      maxItems,
      offsets: BRC40_ENTITY_ORDER.map((name, i) => ({ name, offset: state.counts[i] })),
    };
    if (state.since !== null) req.since = state.since;
    return req;
  }

  function processSyncChunk(chunk) {
    if (!chunk || typeof chunk !== 'object') {
      throw new WalletError('bad-argument', 'BRC-40 chunk must be an object');
    }
    assertNoNulls(chunk, 'chunk');
    if (chunk.userIdentityKey !== identityKey) {
      throw new WalletError('invalid-format', 'chunk userIdentityKey does not match consumer identityKey');
    }
    if (chunk.fromStorageIdentityKey !== remoteStorageIdentityKey
        || chunk.toStorageIdentityKey !== storageIdentityKey) {
      throw new WalletError('invalid-format', 'chunk storage identity keys mismatch');
    }

    // Clone candidate state so any Bend refusal leaves durable consumer state untouched
    const nextCounts = [...state.counts];
    let nextCycleMax = state.cycleMaxUpdated;
    const entityEmptyStates = [];
    const stagedIdUpdates = [];
    const stagedRows = [];

    for (let i = 0; i < BRC40_ENTITY_ORDER.length; i++) {
      const name = BRC40_ENTITY_ORDER[i];
      const arr = chunk[name];
      if (!Array.isArray(arr)) {
        throw new WalletError('invalid-format', `missing required entity array '${name}' in chunk`);
      }
      entityEmptyStates.push(arr.length === 0);
      const pkName = PK_FIELD[name];
      const idMap = state.idMaps[name];
      for (const row of arr) {
        if (typeof row.updated_at === 'string') {
          if (nextCycleMax === null || row.updated_at > nextCycleMax) {
            nextCycleMax = row.updated_at;
          }
        }
        if (pkName && row[pkName] !== undefined) {
          const pid = BigInt(row[pkName]);
          const existingLocal = idMap.has(pid) ? idMap.get(pid) : null;
          const assignedLocal = row._forceLocalId !== undefined
            ? BigInt(row._forceLocalId)
            : (existingLocal ?? state.nextLocalId[name]++);
          const mapped = bend.brc40IdMapAdvance({
            existingLocalId: existingLocal,
            producerId: pid,
            localId: assignedLocal,
          });
          if (mapped.status !== 'ok') {
            throw new WalletError(mapped.status, `BRC-40 idMap conflict on ${name}[${pid}] (${mapped.status})`);
          }
          stagedIdUpdates.push({ name, pid: mapped.producerId, lid: mapped.localId });
          stagedRows.push({ name, key: String(mapped.localId), row: { ...row, [pkName]: Number(mapped.localId) } });
        } else {
          stagedRows.push({ name, key: JSON.stringify(row), row });
        }
      }
      nextCounts[i] += arr.length;
    }

    const adv = bend.brc40AdvanceCycle({
      since: state.since,
      counts: nextCounts,
      entityEmptyStates,
      cycleMaxUpdated: nextCycleMax,
    });
    if (adv.status !== 'ok') {
      throw new WalletError(adv.status, `BRC-40 cursor transition rejected by Bend (${adv.status})`);
    }

    // Commit atomically after all Bend gates pass
    for (const u of stagedIdUpdates) state.idMaps[u.name].set(u.pid, u.lid);
    for (const r of stagedRows) state.merged[r.name].set(r.key, r.row);
    state.since = adv.since;
    state.counts = adv.counts;
    if (adv.complete) state.cycleMaxUpdated = null;
    else state.cycleMaxUpdated = nextCycleMax;

    return { complete: adv.complete, since: state.since, counts: [...state.counts] };
  }

  function runSyncCycle(producer, opts = {}) {
    let chunks = 0;
    while (true) {
      const req = buildRequest(opts);
      const chunk = producer.getSyncChunk(req);
      const res = processSyncChunk(chunk);
      chunks++;
      if (res.complete) return { chunks, ...res };
      if (chunks > 1000) throw new WalletError('resource-limit', 'BRC-40 sync cycle exceeded 1000 chunks');
    }
  }

  return {
    buildRequest,
    processSyncChunk,
    runSyncCycle,
    getState: () => ({
      since: state.since,
      counts: [...state.counts],
      cycleMaxUpdated: state.cycleMaxUpdated,
      mergedCounts: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, state.merged[n].size])),
      mergedRows: (name) => [...state.merged[name].values()],
    }),
    snapshotState: () => ({
      since: state.since,
      counts: [...state.counts],
      cycleMaxUpdated: state.cycleMaxUpdated,
      idMaps: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, [...state.idMaps[n].entries()]])),
      nextLocalId: { ...state.nextLocalId },
      merged: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, [...state.merged[n].entries()]])),
    }),
    restoreState: (snap) => {
      state = {
        since: snap.since,
        counts: [...snap.counts],
        cycleMaxUpdated: snap.cycleMaxUpdated,
        idMaps: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, new Map(snap.idMaps[n])])),
        nextLocalId: { ...snap.nextLocalId },
        merged: Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, new Map(snap.merged[n])])),
      };
    },
  };
}
