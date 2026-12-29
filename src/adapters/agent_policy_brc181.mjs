import crypto from 'node:crypto';
import {
  brc181VerifyPolicyEnvelope,
  brc181CheckActionOptions,
  brc181CheckChildAttenuation,
  brc181EvalEnvelopeSpend,
  brc181PolicyRevisionSupersession,
} from '@bendbsv/core/consumer';

export class AgentSpendError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'AgentSpendError';
    this.code = code;
    this.details = details;
  }
}

function sha256Buf(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
}

/**
 * Constant-time BRC-181 §6 X-Agent-Token registry (`agt_` + 32B CSPRNG base64url).
 * Stores only SHA-256 digests and compares with crypto.timingSafeEqual; supports
 * instant revocation and never exposes raw token strings in metadata or errors.
 */
export function createAgentTokenRegistry({ nowFn = () => BigInt(Math.floor(Date.now() / 1000)) } = {}) {
  const entries = new Map();
  let seq = 0;

  function issue({ accountId }) {
    const id = `tok_${++seq}`;
    const raw = `agt_${crypto.randomBytes(32).toString('base64url')}`;
    entries.set(id, {
      id,
      accountId: BigInt(accountId),
      digest: sha256Buf(raw),
      revoked: false,
      createdAt: BigInt(nowFn()),
    });
    return { tokenId: id, token: raw };
  }

  function verify(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken.startsWith('agt_')) {
      return { valid: false, reason: 'malformed-token' };
    }
    const candidate = sha256Buf(rawToken);
    let matched = null;
    for (const rec of entries.values()) {
      const eq = crypto.timingSafeEqual(candidate, rec.digest);
      if (eq && !rec.revoked) {
        matched = rec;
      }
    }
    if (!matched) {
      return { valid: false, reason: 'unauthorized-or-revoked' };
    }
    return { valid: true, tokenId: matched.id, accountId: matched.accountId };
  }

  function revoke(tokenId) {
    const rec = entries.get(tokenId);
    if (!rec) return false;
    rec.revoked = true;
    return true;
  }

  return Object.freeze({ issue, verify, revoke });
}

/**
 * Bend-backed BRC-181 Autonomous-Agent Spend Policy Controller.
 */
export function createAgentSpendController({
  pinnedIssuer,
  accountId,
  origin,
  policyWireJson,
  tokenRegistry,
  manifestEnforcer = null,
  manifestCapabilityId = 'wallet.agent.createAction',
  nowFn = () => BigInt(Math.floor(Date.now() / 1000)),
  maxDepth = 1n,
  initialRevision = null,
  initialLedger = {},
} = {}) {
  if (!pinnedIssuer || !policyWireJson || !tokenRegistry) {
    throw new Error('pinnedIssuer, policyWireJson, and tokenRegistry are required');
  }
  const acct = BigInt(accountId);
  let activeWire = policyWireJson;
  const initCheck = brc181VerifyPolicyEnvelope({
    wireJson: activeWire,
    pinnedIssuer,
    accountId: acct,
    origin,
    maxDepth,
  });
  if (initCheck.status !== 'ok') {
    throw new AgentSpendError('ERR_INVALID_POLICY', `Initial BRC-181 policy envelope rejected: ${initCheck.status}`);
  }

  let currentRevision = initialRevision ?? null;
  let ledger = {
    frozen: Boolean(initialLedger.frozen ?? false),
    frozenReason: String(initialLedger.frozenReason ?? ''),
    periodSpent: BigInt(initialLedger.periodSpent ?? 0n),
    spentTotal: BigInt(initialLedger.spentTotal ?? 0n),
    actionsInWindow: BigInt(initialLedger.actionsInWindow ?? 0n),
    distinctSeenDests: BigInt(initialLedger.distinctSeenDests ?? 0n),
    periodNewDests: BigInt(initialLedger.periodNewDests ?? 0n),
    burstCount: BigInt(initialLedger.burstCount ?? 0n),
  };
  let reservationSeq = 0n;
  let queue = Promise.resolve();

  function enqueue(fn) {
    const next = queue.then(fn, fn);
    queue = next.catch(() => {});
    return next;
  }

  function updatePolicy({ wireJson, candidateRevision, signatureValid = true }) {
    return enqueue(async () => {
      const sup = brc181PolicyRevisionSupersession({
        current: currentRevision,
        candidate: candidateRevision,
        signatureValid,
      });
      if (sup.status !== 'ok' || (sup.outcome !== 'install-first' && sup.outcome !== 'supersede')) {
        throw new AgentSpendError(
          'ERR_POLICY_SUPERSESSION_REFUSED',
          `Policy revision refused: ${sup.outcome ?? sup.status}`,
          { outcome: sup.outcome ?? sup.status },
        );
      }
      const env = brc181VerifyPolicyEnvelope({
        wireJson,
        pinnedIssuer,
        accountId: acct,
        origin,
        maxDepth,
      });
      if (env.status !== 'ok') {
        throw new AgentSpendError('ERR_INVALID_POLICY', `Candidate policy envelope invalid: ${env.status}`);
      }
      activeWire = wireJson;
      currentRevision = candidateRevision;
      return { outcome: sup.outcome, digest: env.digest };
    });
  }

  function checkChildDelegation(params) {
    return brc181CheckChildAttenuation(params);
  }

  function executeAction({
    token,
    requestOrigin = origin,
    outputs = [],
    options = {},
    feeKind = 'known',
    fee = 0n,
    newDistinctDests = 0n,
    executeTxFn = null,
  }) {
    return enqueue(async () => {
      // 1. BRC-179 manifest gate FIRST (R002)
      if (manifestEnforcer) {
        manifestEnforcer.assertAllowed(manifestCapabilityId);
      }

      // 2. Constant-time X-Agent-Token verification (§6)
      const auth = tokenRegistry.verify(token);
      if (!auth.valid || auth.accountId !== acct) {
        throw new AgentSpendError('ERR_UNAUTHORIZED', 'Invalid or revoked agent token');
      }

      // 3. §7 action option restrictions (noSend, sendWith, acceptDelayedBroadcast)
      const optCheck = brc181CheckActionOptions({
        noSend: Boolean(options.noSend),
        hasSendWith: Array.isArray(options.sendWith) ? options.sendWith.length > 0 : Boolean(options.hasSendWith),
        acceptDelayedBroadcast: Boolean(options.acceptDelayedBroadcast),
      });
      if (optCheck.status !== 'ok' || !optCheck.allowed) {
        throw new AgentSpendError(
          'ERR_FORBIDDEN_ACTION_OPTION',
          `BRC-181 §7 refused action option: ${optCheck.reason ?? optCheck.status}`,
          { reason: optCheck.reason },
        );
      }

      // 4. Pre-build policy evaluation via Bend
      const now = BigInt(nowFn());
      const pre = brc181EvalEnvelopeSpend({
        wireJson: activeWire,
        pinnedIssuer,
        accountId: acct,
        origin: requestOrigin,
        maxDepth,
        outputs,
        now,
        feeKind,
        fee: BigInt(fee),
        ledger,
        newDistinctDests: BigInt(newDistinctDests),
      });
      if (pre.status !== 'ok') {
        throw new AgentSpendError('ERR_POLICY_EVAL_FAILED', `Policy evaluation error: ${pre.status}`);
      }
      if (pre.verdict !== 'allow-auto') {
        return {
          status: pre.verdict,
          reason: pre.reason,
          periodSpent: pre.periodSpent,
          spentTotal: pre.spentTotal,
          committed: false,
        };
      }

      // 5. Reserve atomically & run signer/builder; re-check actual fee post-build and rollback on failure
      const seq = ++reservationSeq;
      const snapshot = { ...ledger };
      try {
        let finalDecision = pre;
        let txResult = null;
        if (typeof executeTxFn === 'function') {
          txResult = await executeTxFn({ seq, outputs });
          if (txResult && (txResult.actualFee !== undefined || txResult.actualFeeKind !== undefined)) {
            const post = brc181EvalEnvelopeSpend({
              wireJson: activeWire,
              pinnedIssuer,
              accountId: acct,
              origin: requestOrigin,
              maxDepth,
              outputs,
              now: BigInt(nowFn()),
              feeKind: txResult.actualFeeKind ?? 'known',
              fee: BigInt(txResult.actualFee ?? 0n),
              ledger: snapshot,
              newDistinctDests: BigInt(newDistinctDests),
            });
            if (post.status !== 'ok' || post.verdict !== 'allow-auto') {
              ledger = snapshot;
              return {
                status: post.verdict ?? 'reject',
                reason: post.reason ?? post.status,
                periodSpent: snapshot.periodSpent,
                spentTotal: snapshot.spentTotal,
                committed: false,
                rolledBack: true,
              };
            }
            finalDecision = post;
          }
        }
        ledger = {
          ...snapshot,
          periodSpent: finalDecision.periodSpent,
          spentTotal: finalDecision.spentTotal,
          actionsInWindow: snapshot.actionsInWindow + 1n,
          distinctSeenDests: snapshot.distinctSeenDests + BigInt(newDistinctDests),
          periodNewDests: snapshot.periodNewDests + BigInt(newDistinctDests),
          burstCount: snapshot.burstCount + 1n,
        };
        return {
          status: 'allow-auto',
          seq,
          periodSpent: ledger.periodSpent,
          spentTotal: ledger.spentTotal,
          committed: true,
          txResult,
        };
      } catch (err) {
        ledger = snapshot;
        throw err;
      }
    });
  }

  return Object.freeze({
    get ledger() { return { ...ledger }; },
    get currentRevision() { return currentRevision; },
    updatePolicy,
    checkChildDelegation,
    executeAction,
  });
}
