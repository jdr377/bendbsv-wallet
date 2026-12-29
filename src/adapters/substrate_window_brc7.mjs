// BRC-7 Window (`window.CWI`) Wallet Communication Substrate.
// Exposes the exact 28 current BRC-100 methods (zero legacy aliases) and gates
// every call through pure Bend's `brc7ValidateWindowCall`.

import {
  brc56CallNameOfCode,
  brc7ValidateWindowCall,
} from '@bendbsv/core/consumer';

export const BRC7_CWI_METHODS = Object.freeze(
  Array.from({ length: 28 }, (_, i) => {
    const res = brc56CallNameOfCode(i + 1);
    if (res.status !== 'ok') throw new Error(`Missing BRC-100 method name for code ${i + 1}`);
    return res.name;
  }),
);

/**
 * Validate a single `window.CWI.<method>(params)` invocation in Bend and invoke
 * `dispatch(method, params)` only when Bend returns `dispatch`.
 */
export async function invokeBrc7WindowCall({ method, params = {}, authenticated = false, dispatch }) {
  const argsIsObject = params !== null && typeof params === 'object' && !Array.isArray(params);
  const gate = brc7ValidateWindowCall({
    method: String(method || ''),
    authenticated: authenticated === true,
    argsIsObject,
  });
  if (gate.status !== 'ok') {
    throw Object.assign(new Error('Invalid BRC-7 window.CWI invocation.'), { code: 'ERR_INVALID_REQUEST' });
  }
  if (gate.decision === 'unknown-method') {
    throw Object.assign(new Error(`Unknown or deprecated BRC-7 CWI method: ${method}`), {
      code: 'ERR_UNKNOWN_METHOD',
      decision: gate.decision,
    });
  }
  if (gate.decision === 'invalid-params') {
    throw Object.assign(new Error('BRC-7 window.CWI parameters must be a plain object.'), {
      code: 'ERR_INVALID_PARAMS',
      decision: gate.decision,
    });
  }
  if (gate.decision === 'auth-required') {
    throw Object.assign(new Error('Wallet authentication is required before calling this method.'), {
      code: 'ERR_AUTHENTICATION_REQUIRED',
      decision: gate.decision,
      callCode: gate.callCode,
    });
  }
  return dispatch(method, params);
}

/**
 * Build a BRC-7 `window.CWI` object exposing all 28 current BRC-100 methods
 * (and zero legacy aliases like `createCertificate` or `findCertificates`).
 */
export function createBrc7WindowCwi({ dispatch, isAuthenticated }) {
  if (typeof dispatch !== 'function') {
    throw new TypeError('createBrc7WindowCwi requires a dispatch(method, params) function');
  }
  const authFn = typeof isAuthenticated === 'function' ? isAuthenticated : () => Boolean(isAuthenticated);
  const cwi = {};
  for (const method of BRC7_CWI_METHODS) {
    cwi[method] = (params = {}) => invokeBrc7WindowCall({
      method,
      params,
      authenticated: authFn(),
      dispatch,
    });
  }
  return Object.freeze(cwi);
}
