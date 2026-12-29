export {
  createBrc116ApprovalPolicy,
  ADMIN_TOKEN_BASKETS,
  normalizeOriginator,
  parseManifest,
  scanManifestDescriptions,
  validateManifestUrl,
} from './brc116_permissions.mjs';

/**
 * Originator-scoped ApprovalPolicy adapter (default deny for unknown origins).
 */
export function createApprovalPolicy({
  allowedOrigins = ['wallet://local'],
  maxAutoSpendSatoshis = 100000n,
  deniedBaskets = [],
  onPrompt = null,
} = {}) {
  const allowed = new Set(allowedOrigins);
  const blockedBaskets = new Set(deniedBaskets);

  return {
    async authorize(req) {
      if (!req || !allowed.has(req.origin)) {
        if (req.seekPermission !== false && typeof onPrompt === 'function') {
          return await onPrompt(req);
        }
        return 'denied';
      }
      if (req.basket && blockedBaskets.has(req.basket)) {
        return 'denied';
      }
      if (req.action === 'createPayment' && typeof req.satoshis === 'bigint' && req.satoshis > maxAutoSpendSatoshis) {
        if (req.seekPermission === false) {
          return 'denied';
        }
        if (typeof onPrompt === 'function') {
          return await onPrompt(req);
        }
        return 'prompt-required';
      }
      return 'authorized';
    },
  };
}
