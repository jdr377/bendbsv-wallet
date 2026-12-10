import { closeSync, existsSync, fsyncSync, fstatSync, linkSync, mkdirSync,
  openSync, readdirSync, readSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { VerifiedHeaderStore, HeaderChainError, MAINNET_GENESIS_CHECKPOINT, bytesToHex, hexToBytes, mainnetStateMatchesTip } from '../runtime/header_store.mjs';

const HEADER_BYTES = 80;
const FRAME_BYTES = 80;
const LEGACY_MAGIC = Buffer.from('BHA1');
const MAGIC = Buffer.from('BHA2');
const MAX_STATE_BYTES = 5957;
const MAX_RANGE = 2000;
const fileName = (index) => index.toString(16).padStart(16, '0') + '.bha';

function readBytes(fd, size, position) {
  const bytes = Buffer.allocUnsafe(size);
  let copied = 0;
  while (copied < size) {
    const count = readSync(fd, bytes, copied, size - copied, position + copied);
    if (!count) throw new HeaderChainError('invalid-format', 'truncated header archive segment');
    copied += count;
  }
  return bytes;
}

function readFrame(path) {
  const fd = openSync(path, 'r');
  try {
    const frame = readBytes(fd, FRAME_BYTES, 0);
    const first = frame.readBigUInt64LE(4);
    const count = frame.readUInt32LE(12);
    const magic = frame.subarray(0, 4);
    const qualified = magic.equals(MAGIC);
    const end = FRAME_BYTES + count * HEADER_BYTES;
    const stateSize = fstatSync(fd).size - end;
    if (!count || count > MAX_RANGE || (!qualified && !magic.equals(LEGACY_MAGIC)) ||
        (qualified ? stateSize <= 0 || stateSize > MAX_STATE_BYTES : stateSize !== 0)) {
      throw new HeaderChainError('invalid-format', 'invalid header archive segment');
    }
    const height = first + BigInt(count - 1);
    if (height > 0xffffffffffffffffn) {
      throw new HeaderChainError('invalid-format', 'header archive range overflows its height field');
    }
    const row = {
      path, first, height, last: height,
      headerId: Uint8Array.from(frame.subarray(16, 48)),
      cumulativeWork: Uint8Array.from(frame.subarray(48, 80)),
      state: qualified ? Uint8Array.from(readBytes(fd, stateSize, end)) : null,
    };
    if (qualified && !mainnetStateMatchesTip(row.state, row)) {
      throw new HeaderChainError('invalid-format', 'archive difficulty state does not match its tip');
    }
    return row;
  } finally {
    closeSync(fd);
  }
}

function rawRange(span, height, count) {
  const fd = openSync(span.path, 'r');
  try {
    return readBytes(fd, count * HEADER_BYTES, FRAME_BYTES + Number(height - span.first) * HEADER_BYTES);
  } finally {
    closeSync(fd);
  }
}

function rawAt(span, height) {
  return Uint8Array.from(rawRange(span, height, 1));
}

function installSpan(spans, row) {
  while (spans.length && spans.at(-1).first >= row.first) spans.pop();
  const prev = spans.at(-1);
  if (prev && prev.last >= row.first) prev.last = row.first - 1n;
  spans.push({ ...row });
}

function tipFields(tip) {
  return {
    height: tip.height.toString(), headerIdHex: bytesToHex(tip.headerId),
    cumulativeWorkHex: bytesToHex(tip.cumulativeWork),
  };
}

function makeBackend(root, publishWithNative) {
  let spans = [];
  let last = null;
  let generation = 0n;
  const genesis = MAINNET_GENESIS_CHECKPOINT;

  function findSpan(height) {
    let lo = 0;
    let hi = spans.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const span = spans[mid];
      if (height < span.first) hi = mid - 1;
      else if (height > span.last) lo = mid + 1;
      else return span;
    }
    return null;
  }

  function getRecord(height) {
    const span = findSpan(height);
    if (!span) return null;
    const header = rawAt(span, height);
    const next = findSpan(height + 1n);
    const headerId = next ? rawAt(next, height + 1n).slice(4, 36) : span.headerId.slice();
    return { height, header, headerId, cumulativeWork: height === span.height ? span.cumulativeWork.slice() : null };
  }

  return {
    load() {
      spans = [];
      last = null;
      generation = 0n;
      for (const name of readdirSync(root).filter((name) => /^[0-9a-f]{16}\.bha$/.test(name)).sort()) {
        if (name !== fileName(generation)) throw new HeaderChainError('invalid-format', 'header archive generation is missing');
        const row = readFrame(join(root, name));
        if (!last) {
          if (row.first !== 0n || row.height !== 0n ||
              !Buffer.from(rawAt(row, 0n)).equals(Buffer.from(genesis.header)) ||
              !Buffer.from(row.headerId).equals(Buffer.from(genesis.headerId)) ||
              !Buffer.from(row.cumulativeWork).equals(Buffer.from(genesis.cumulativeWork))) {
            throw new HeaderChainError('invalid-receipt', 'archive does not start at BSV mainnet Genesis');
          }
        } else if (row.first < 1n || row.first > last.height + 1n) {
          throw new HeaderChainError('invalid-format', 'header archive has a discontinuous segment');
        }
        installSpan(spans, row);
        last = row;
        generation++;
      }
      return last ? {
        schema: 1, checkpoint: { ...tipFields(genesis), headerHex: bytesToHex(genesis.header) },
        tip: tipFields(last), headers: [],
        ...(last.state ? { difficultyStateHex: bytesToHex(last.state) } : {}),
      } : null;
    },

    getRecord,
    getRecords(heights) {
      const records = [];
      for (let i = 0; i < heights.length;) {
        const first = heights[i];
        const span = findSpan(first);
        if (!span) {
          records.push(null);
          i++;
          continue;
        }
        let n = 1;
        while (i + n < heights.length && heights[i + n] === first + BigInt(n) &&
               heights[i + n] <= span.last) n++;
        const lastHeight = heights[i + n - 1];
        const withinSpan = lastHeight < span.last;
        const bytes = rawRange(span, first, n + Number(withinSpan));
        const next = !withinSpan ? findSpan(lastHeight + 1n) : null;
        for (let j = 0; j < n; j++) {
          const height = heights[i + j];
          const offset = j * HEADER_BYTES;
          const id = j + 1 < n || withinSpan ? bytes.subarray(offset + HEADER_BYTES + 4, offset + HEADER_BYTES + 36)
            : next ? rawAt(next, height + 1n).subarray(4, 36) : span.headerId;
          records.push({
            height, header: Uint8Array.from(bytes.subarray(offset, offset + HEADER_BYTES)),
            headerId: Uint8Array.from(id), cumulativeWork: height === span.height ? span.cumulativeWork.slice() : null,
          });
        }
        i += n;
      }
      return records;
    },
    replayBatchSize(first, limit) {
      const span = findSpan(first);
      return span ? Math.min(limit, Number(span.last - first + 1n)) : limit;
    },
    getDifficultyCheckpoint(height) {
      for (let i = spans.length - 1; i >= 0; i--) {
        const span = spans[i];
        if (span.height <= height && span.height === span.last && span.state) {
          return { tip: span, state: span.state };
        }
      }
      return null;
    },

    findHeight(id) {
      if (!last) return undefined;
      if (id === bytesToHex(last.headerId)) return last.height;
      // Every header commits its predecessor's ID. Read an entire segment
      // at a time during uncommon reverse lookups.
      for (let i = spans.length - 1; i >= 0; i--) {
        const span = spans[i];
        const fd = openSync(span.path, 'r');
        try {
          const bytes = readBytes(fd, Number(span.last - span.first + 1n) * HEADER_BYTES, FRAME_BYTES);
          for (let offset = 0; offset < bytes.length; offset += HEADER_BYTES) {
            const height = span.first + BigInt(offset / HEADER_BYTES);
            if (height > 0n && bytes.toString('hex', offset + 4, offset + 36) === id) return height - 1n;
          }
        } finally {
          closeSync(fd);
        }
      }
      return undefined;
    },

    async commit({ previousTip, metadata, added }) {
      const currentMatches = previousTip === null ? last === null :
        (last && last.height === previousTip.height && bytesToHex(last.headerId) === bytesToHex(previousTip.headerId) &&
          bytesToHex(last.cumulativeWork) === bytesToHex(previousTip.cumulativeWork));
      if (!currentMatches || existsSync(join(root, fileName(generation)))) {
        throw new HeaderChainError('conflict', 'file archive tip changed before commit');
      }
      if (!added.length || added.length > MAX_RANGE) throw new HeaderChainError('resource-limit', 'invalid archive segment size');
      const first = added[0].height;
      const tip = metadata.tip;
      const nextPath = join(root, fileName(generation));
      const state = hexToBytes(metadata.difficultyStateHex);
      if (first !== 0n && !state.length) throw new HeaderChainError('invalid-format', 'archive publication needs verified mainnet difficulty state');
      if (publishWithNative) {
        await publishWithNative({ directory: root, previousTip, first, headers: added.map((record) => record.header) });
      } else {
        const tempPath = join(root, '.' + randomUUID() + '.tmp');
        const end = FRAME_BYTES + added.length * HEADER_BYTES;
        const frame = Buffer.alloc(end + state.length);
        (state.length ? MAGIC : LEGACY_MAGIC).copy(frame);
        frame.writeBigUInt64LE(first, 4);
        frame.writeUInt32LE(added.length, 12);
        Buffer.from(tip.headerIdHex, 'hex').copy(frame, 16);
        Buffer.from(tip.cumulativeWorkHex, 'hex').copy(frame, 48);
        for (const [index, rec] of added.entries()) frame.set(rec.header, FRAME_BYTES + index * HEADER_BYTES);
        frame.set(state, end);
        const fd = openSync(tempPath, 'wx', 0o600);
        try {
          try {
            writeFileSync(fd, frame);
            fsyncSync(fd);
          } finally {
            closeSync(fd);
          }
          // Atomic create without replacing an already-published generation.
          linkSync(tempPath, nextPath);
        } catch (error) {
          if (error.code === 'EEXIST') throw new HeaderChainError('conflict', 'another process committed this header generation');
          throw error;
        } finally {
          unlinkSync(tempPath);
        }
        if (process.platform !== 'win32') {
          const dir = openSync(root, 'r');
          try { fsyncSync(dir); } finally { closeSync(dir); }
        }
      }
      const row = readFrame(nextPath);
      if (row.first !== first || row.height.toString() !== tip.height ||
          bytesToHex(row.headerId) !== tip.headerIdHex || bytesToHex(row.cumulativeWork) !== tip.cumulativeWorkHex ||
          bytesToHex(row.state ?? new Uint8Array()) !== metadata.difficultyStateHex) {
        throw new HeaderChainError('invalid-receipt', 'C and JavaScript archive tips disagree');
      }
      installSpan(spans, row);
      last = row;
      generation++;
    },
  };
}

/** Immutable binary ranges with atomic publication on a hard-link-capable local filesystem. */
export class FileHeaderArchive extends VerifiedHeaderStore {
  constructor(directory, { publishWithNative } = {}) {
    const root = resolve(directory);
    mkdirSync(root, { recursive: true });
    super({ checkpoint: MAINNET_GENESIS_CHECKPOINT, backend: makeBackend(root, publishWithNative) });
    this.directory = root;
  }
}
