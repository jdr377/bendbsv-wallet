(() => {
  const protocol = 'bendbsv-cwi-v1';
  const target = location.origin;
  if (target === 'null') return;
  const paymentPorts = new Map();
  const unavailable = { ok: false, error: { code: 1, message: 'BendBSV wallet connection is unavailable.' } };

  function requestPayment(request) {
    if (paymentPorts.has(request.id)) return Promise.resolve(unavailable);
    return new Promise((resolve) => {
      const port = chrome.runtime.connect({ name: 'bendbsv-payment-v1' });
      paymentPorts.set(request.id, port);
      const heartbeat = setInterval(() => port.postMessage({ heartbeat: true }), 8000);
      function finish(reply) {
        clearInterval(heartbeat);
        paymentPorts.delete(request.id);
        resolve(reply);
      }
      port.onDisconnect.addListener(() => {
        void chrome.runtime.lastError;
        finish(unavailable);
      });
      port.onMessage.addListener((reply) => {
        finish(reply);
        port.disconnect();
      });
      port.postMessage({ method: request.method, args: request.args, originator: request.originator });
    });
  }

  window.addEventListener('message', async (event) => {
    if (event.source !== window || event.origin !== target) return;
    const request = event.data;
    if (request?.protocol !== protocol || typeof request.id !== 'string' ||
        !/^[0-9a-f-]{36}$/.test(request.id)) return;
    if (request.direction === 'cancel') {
      paymentPorts.get(request.id)?.disconnect();
      return;
    }
    if (request.direction !== 'request' || typeof request.method !== 'string' || request.method.length > 50) return;

    let reply;
    try {
      reply = ['createAction', 'signAction', 'internalizeAction'].includes(request.method) ? await requestPayment(request) :
        await chrome.runtime.sendMessage({ channel: 'cwi', method: request.method, args: request.args, originator: request.originator });
    } catch {
      reply = unavailable;
    }
    window.postMessage({ ...reply, protocol, direction: 'response', id: request.id }, target);
  });
})();
