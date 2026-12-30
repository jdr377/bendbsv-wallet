import {
  brc249SignHolderRecord,
  brc249VerifyHolderRecord,
  brc249SignReleaseRequest,
  brc249VerifyReleaseRequest,
  brc249SignReleaseAccept,
  brc249VerifyReleaseAccept,
  brc249SpendGate,
  brc249CheckTransition,
  brc249ReserveStep,
  brc249ReleaseStep,
  brc249TakeStep,
  brc249VaultLinkGate,
  brc249RestorePlan,
} from '@bendbsv/core/consumer';

export function createBrc249HoldingManager({
  deviceId,
  accountPrivKey,
  identityKey,
  heldHere = true,
  localSeq = 0n,
  fresh = false,
  isReadOnly = false,
} = {}) {
  let state = {
    heldHere: Boolean(heldHere),
    localSeq: BigInt(localSeq),
    fresh: Boolean(fresh),
    isReadOnly: Boolean(isReadOnly),
  };

  function assertOk(r, label) {
    if (r.status !== 'ok') {
      const err = new Error(`BRC-249 ${label} failed: ${r.status}`);
      err.code = r.status;
      throw err;
    }
    return r;
  }

  return {
    get state() { return { ...state }; },

    markGap() {
      state.fresh = false;
    },

    signHolderRecord({ recordState = 'held', seq, at }) {
      return assertOk(
        brc249SignHolderRecord({ privKey: accountPrivKey, deviceId, state: recordState, seq: BigInt(seq), at: BigInt(at) }),
        'signHolderRecord',
      );
    },

    verifyHolderRecord(record) {
      return brc249VerifyHolderRecord({
        v: BigInt(record.v ?? 1),
        identityKey: record.identityKey,
        expectedIdentityKey: identityKey,
        deviceId: record.deviceId,
        state: record.state,
        seq: BigInt(record.seq),
        at: BigInt(record.at),
        signature: record.signature,
      });
    },

    signReleaseRequest({ seq, nonceHex, at }) {
      return assertOk(
        brc249SignReleaseRequest({ privKey: accountPrivKey, deviceId, seq: BigInt(seq), nonceHex, at: BigInt(at) }),
        'signReleaseRequest',
      );
    },

    verifyReleaseRequest(req, nowMs) {
      return brc249VerifyReleaseRequest({
        v: BigInt(req.v ?? 1),
        identityKey: req.identityKey,
        expectedIdentityKey: identityKey,
        deviceId: req.deviceId,
        seq: BigInt(req.seq),
        heldSeq: state.localSeq,
        nonceHex: req.nonceHex,
        at: BigInt(req.at),
        now: BigInt(nowMs),
        signature: req.signature,
      });
    },

    signReleaseAccept({ nonceHex, at }) {
      return assertOk(
        brc249SignReleaseAccept({ privKey: accountPrivKey, deviceId, nonceHex, at: BigInt(at) }),
        'signReleaseAccept',
      );
    },

    verifyReleaseAccept(acc, expectedNonceHex) {
      return brc249VerifyReleaseAccept({
        v: BigInt(acc.v ?? 1),
        identityKey: acc.identityKey,
        expectedIdentityKey: identityKey,
        deviceId: acc.deviceId,
        nonceHex: acc.nonceHex,
        expectedNonceHex,
        at: BigInt(acc.at),
        signature: acc.signature,
      });
    },

    checkSpendGate() {
      return assertOk(brc249SpendGate(state), 'spendGate');
    },

    applyCheckOutcome({ outcome, recordDeviceId = '', recordState = 'held', recordSeq = 0n }) {
      const r = assertOk(
        brc249CheckTransition({
          heldHere: state.heldHere,
          localSeq: state.localSeq,
          fresh: state.fresh,
          myDeviceId: deviceId,
          outcome,
          recordDeviceId,
          recordState,
          recordSeq: BigInt(recordSeq),
        }),
        'checkTransition',
      );
      if (r.action === 'adopt-held-here' || r.action === 'adopt-held-elsewhere' || r.action === 'keep-local-fresh') {
        state.heldHere = r.nextHeldHere;
        state.localSeq = r.nextSeq;
        state.fresh = r.nextFresh;
      }
      return r;
    },

    stepReserve(opts) {
      return assertOk(brc249ReserveStep(opts), 'reserveStep');
    },

    stepRelease({ uploadOk, hasRecord = true, recordSeq = state.localSeq, recordHeldByOther = false }) {
      const r = assertOk(
        brc249ReleaseStep({
          localSeq: state.localSeq,
          uploadOk,
          hasRecord,
          recordSeq: BigInt(recordSeq),
          recordHeldByOther,
        }),
        'releaseStep',
      );
      if (r.action === 'adopt-rival') {
        state.heldHere = false;
        state.localSeq = r.seq;
      }
      return r;
    },

    stepTake(opts) {
      return assertOk(brc249TakeStep({ myDeviceId: deviceId, ...opts }), 'takeStep');
    },

    checkVaultLink(opts) {
      return assertOk(brc249VaultLinkGate(opts), 'vaultLinkGate');
    },

    planRestore(opts) {
      return assertOk(brc249RestorePlan(opts), 'restorePlan');
    },
  };
}
