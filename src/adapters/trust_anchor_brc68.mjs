import {
  brc68ValidateManifestUrl,
  brc68ParseManifestJson,
} from '@bendbsv/core/consumer';

export function validateBrc68ManifestUrl(url) {
  return brc68ValidateManifestUrl(url);
}

export function parseBrc68Manifest(json, opts = {}) {
  return brc68ParseManifestJson(json, opts);
}

/**
 * Live BRC-68 Trust Anchor resolver backed 100% by pure Bend URL & manifest validation.
 * Fails closed BEFORE any network fetch if the manifest URL is not strict https://<FQDN>/manifest.json.
 */
export function createBrc68TrustResolver({
  fetchImpl = globalThis.fetch,
  allowLegacyBabbage = false,
  requireHttpsIcon = true,
} = {}) {
  return {
    async resolveDomain(domainOrUrl, opts = {}) {
      const raw = String(domainOrUrl ?? '');
      const url = raw.includes('://') ? raw : `https://${raw}/manifest.json`;
      const urlCheck = brc68ValidateManifestUrl(url);
      if (urlCheck.status !== 'ok') {
        return { status: urlCheck.status, url };
      }
      if (typeof fetchImpl !== 'function') {
        return { status: 'missing-dependency', url };
      }
      const resp = await fetchImpl(url, { method: 'GET', headers: { accept: 'application/json' } });
      if (!resp || !resp.ok) {
        return { status: 'runtime-failed', url, httpStatus: resp ? resp.status : 0 };
      }
      const text = await resp.text();
      const parsed = brc68ParseManifestJson(text, {
        allowLegacyBabbage: opts.allowLegacyBabbage ?? allowLegacyBabbage,
        requireHttpsIcon: opts.requireHttpsIcon ?? requireHttpsIcon,
      });
      if (parsed.status !== 'ok') return { ...parsed, url };
      return { ...parsed, url };
    },
  };
}
