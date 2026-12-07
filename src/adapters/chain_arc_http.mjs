const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/**
 * Zero-dependency fetch()-based ARC / 1sat-stack HTTP chain & broadcast adapter.
 * Callers inject an authenticated header/anchor provider and optional API key.
 */
export class ArcHttpChainProvider {
  constructor({
    arcUrl,
    apiKey = null,
    getAnchorAndHeaders,
    getInputBeef = async () => null,
    fetchImpl = globalThis.fetch,
  }) {
    if (!arcUrl || typeof getAnchorAndHeaders !== 'function') {
      throw new Error('ArcHttpChainProvider requires { arcUrl, getAnchorAndHeaders }');
    }
    this.arcUrl = arcUrl.replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.getAnchorAndHeaders = getAnchorAndHeaders;
    this._getInputBeef = getInputBeef;
    this.fetchImpl = fetchImpl;
  }

  async getSpvOptions(mode) {
    const view = await this.getAnchorAndHeaders();
    return {
      mode,
      baseHeight: view.baseHeight,
      anchor: view.anchor,
      headers: view.headers,
      flags: view.flags ?? 25,
      scriptWork: view.scriptWork ?? 4096,
      minimumFee: view.minimumFee ?? 0n,
      finality: view.finality ?? null,
    };
  }

  async getInputBeef(txidHex) {
    return await this._getInputBeef(txidHex);
  }

  async broadcast(txidHex, signedTx) {
    const headers = { 'content-type': 'application/json' };
    if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
    const res = await this.fetchImpl(`${this.arcUrl}/v1/tx`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ rawTx: toHex(signedTx) }),
    });
    if (!res.ok) {
      throw new Error(`ARC broadcast failed (${res.status}): ${await res.text()}`);
    }
    return { accepted: true, txidHex };
  }
}
