(() => {
  if ('CWI' in window) return;

  const protocol = 'bendbsv-cwi-v1';
  const target = location.origin;
  if (target === 'null') return;

  const pending = new Map();
  const timeoutMs = 10000;
  const probeMethods = new Set(['getVersion', 'getNetwork', 'getHeight', 'isAuthenticated']);
  const methods = [
    'getVersion', 'getNetwork', 'getHeight', 'getHeaderForHeight',
    'getPublicKey', 'isAuthenticated', 'listOutputs',
    'createAction', 'signAction', 'abortAction', 'internalizeAction', 'listActions',
    'relinquishOutput', 'revealCounterpartyKeyLinkage', 'revealSpecificKeyLinkage',
    'encrypt', 'decrypt', 'createHmac', 'verifyHmac', 'createSignature', 'verifySignature',
    'acquireCertificate', 'listCertificates', 'proveCertificate', 'relinquishCertificate',
    'discoverByIdentityKey', 'discoverByAttributes',
  ];

  function walletError(message, code, kind) {
    return Object.assign(new Error(message), { name: 'WalletError', isError: true, code, kind });
  }

  function request(method, args, originator) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) {
      return Promise.reject(walletError('BRC-7 window.CWI parameters must be a plain object.', 6));
    }
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID();
      // BRC-219: substrates MUST NOT abort permission-required requests solely
      // because wall-clock time elapsed. Only non-prompting probes retain a
      // transport-liveness guard; permission-capable calls remain pending until
      // granted, denied, or disconnected by relay.js.
      const timer = probeMethods.has(method)
        ? setTimeout(() => {
            pending.delete(id);
            reject(walletError('BendBSV wallet did not respond.', 1));
          }, timeoutMs)
        : null;
      pending.set(id, { resolve, reject, timer });
      try {
        window.postMessage({ protocol, direction: 'request', id, method, args, originator }, target);
      } catch {
        if (timer !== null) clearTimeout(timer);
        pending.delete(id);
        reject(walletError('Invalid wallet request.', 6));
      }
    });
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== target) return;
    const reply = event.data;
    if (reply?.protocol !== protocol || reply.direction !== 'response') return;
    const waiting = pending.get(reply.id);
    if (!waiting) return;
    if (waiting.timer !== null) clearTimeout(waiting.timer);
    pending.delete(reply.id);
    if (reply.ok === true) waiting.resolve(reply.value);
    else waiting.reject(walletError(reply.error?.message ?? 'Wallet request failed.', reply.error?.code ?? 1, reply.error?.kind));
  });

  const cwi = Object.fromEntries(methods.map((method) =>
    [method, (args = {}, originator) => request(method, args, originator)]));
  cwi.waitForAuthentication = async (args = {}, originator) => {
    for (;;) {
      try {
        return await request('isAuthenticated', args, originator);
      } catch (error) {
        if (error.kind !== 'authentication-required') throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 750));
    }
  };

  Object.defineProperty(window, 'CWI', { value: cwi, configurable: true });
})();
