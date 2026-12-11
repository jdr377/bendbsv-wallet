(() => {
  if ('CWI' in window) return;

  const protocol = 'bendbsv-cwi-v1';
  const target = location.origin;
  if (target === 'null') return;

  const pending = new Map();
  const timeoutMs = 10000;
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
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID();
      const reviewed = ['createAction', 'signAction', 'internalizeAction'].includes(method);
      const timer = setTimeout(() => {
        pending.delete(id);
        if (reviewed) window.postMessage({ protocol, direction: 'cancel', id }, target);
        reject(walletError('BendBSV wallet did not respond.', 1));
      }, reviewed ? 120000 : timeoutMs);
      pending.set(id, { resolve, reject, timer });
      try {
        window.postMessage({ protocol, direction: 'request', id, method, args, originator }, target);
      } catch {
        clearTimeout(timer);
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
    clearTimeout(waiting.timer);
    pending.delete(reply.id);
    if (reply.ok === true) waiting.resolve(reply.value);
    else waiting.reject(walletError(reply.error?.message ?? 'Wallet request failed.', reply.error?.code ?? 1, reply.error?.kind));
  });

  const cwi = Object.fromEntries(methods.map((method) =>
    [method, (args = {}, originator) => request(method, args, originator)]));
  cwi.waitForAuthentication = async (args = {}, originator) => {
    const deadline = Date.now() + 120000;
    while (Date.now() < deadline) {
      try {
        return await request('isAuthenticated', args, originator);
      } catch (error) {
        if (error.kind !== 'authentication-required') throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 750));
    }
    throw walletError('Wallet connection was not approved before the request expired.', 1);
  };

  Object.defineProperty(window, 'CWI', { value: cwi, configurable: true });
})();
