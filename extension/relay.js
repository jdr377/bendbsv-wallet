(() => {
  const protocol = 'bendbsv-cwi-v1';
  const target = location.origin;
  if (target === 'null') return;

  window.addEventListener('message', async (event) => {
    if (event.source !== window || event.origin !== target) return;
    const request = event.data;
    if (request?.protocol !== protocol || request.direction !== 'request' ||
        typeof request.id !== 'string' || !/^[0-9a-f-]{36}$/.test(request.id) ||
        typeof request.method !== 'string' || request.method.length > 50) return;

    let reply;
    try {
      reply = await chrome.runtime.sendMessage({
        channel: 'cwi',
        method: request.method,
        args: request.args,
        originator: request.originator,
      });
    } catch {
      reply = { ok: false, error: { code: 1, message: 'BendBSV wallet connection is unavailable.' } };
    }
    window.postMessage({ ...reply, protocol, direction: 'response', id: request.id }, target);
  });
})();
