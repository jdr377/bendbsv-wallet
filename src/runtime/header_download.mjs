/** At most one request at a time. Keep this wrapper for the lifetime of a peer. */
export function createPacedHeaderSync(source, {
  intervalMs = 1000,
  retries = 3,
  timeoutMs = 15000,
  signal,
  now = () => performance.now(),
  wallNow = Date.now,
  random = Math.random,
  sleep = wait,
} = {}) {
  if (!source?.getTip || !source?.getHeaders ||
      !Number.isSafeInteger(intervalMs) || intervalMs < 1 ||
      !Number.isSafeInteger(retries) || retries < 0 ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new TypeError('invalid paced header sync options');
  }
  let nextRequest = 0;
  let queue = Promise.resolve();

  async function attempt(call) {
    for (let retry = 0; ; retry++) {
      signal?.throwIfAborted();
      while (nextRequest > now()) await sleep(nextRequest - now(), signal);
      signal?.throwIfAborted();
      nextRequest = now() + intervalMs;
      const deadline = AbortSignal.timeout(timeoutMs);
      const requestSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
      try {
        return await call(requestSignal);
      } catch (error) {
        signal?.throwIfAborted();
        const retryable = error?.retryable || error?.name === 'TimeoutError' || error instanceof TypeError;
        if (!retryable) throw error;
        const delay = retryAfterMs(error?.retryAfter, wallNow()) ??
          Math.min(30000, intervalMs * 2 ** retry) * (0.75 + random() * 0.5);
        // Keep the peer cooldown even if this invocation used its last retry.
        nextRequest = Math.max(nextRequest, now() + delay);
        if (retry >= retries) throw error;
      }
    }
  }

  function enqueue(call) {
    const request = queue.then(() => attempt(call));
    queue = request.catch(() => {});
    return request;
  }

  const maxBatchSize = Math.min(2000, source.maxBatchSize ?? 2000);
  return {
    maxBatchSize,
    getTip: () => enqueue((signal) => source.getTip({ signal })),
    getHeaders: (height, count) => {
      if (typeof height !== 'bigint' || height < 0n ||
          !Number.isSafeInteger(count) || count < 1 || count > maxBatchSize) {
        throw new RangeError(`request 1–${maxBatchSize} consecutive headers at a nonnegative height`);
      }
      return enqueue((signal) => source.getHeaders(height, count, { signal }));
    },
  };
}

function retryAfterMs(value, time) {
  if (typeof value !== 'string' || value.length === 0) return null;
  const duration = /^\d+$/.test(value) ? Number(value) * 1000 : Date.parse(value) - time;
  return Number.isFinite(duration) ? Math.max(0, duration) : null;
}

function wait(ms, signal) {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    // Timers clamp around 2^31 ms. The scheduler checks the deadline again
    // before issuing a request.
    const timer = setTimeout(done, Math.min(ms, 2147483647));
    function done() {
      signal?.removeEventListener('abort', abort);
      resolve();
    }
    function abort() {
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
      reject(signal.reason);
    }
    signal?.addEventListener('abort', abort, { once: true });
  });
}
