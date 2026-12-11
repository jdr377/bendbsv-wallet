const version = 1;
const iterations = 600000;
const encoder = new TextEncoder();
const context = encoder.encode('BendBSV Chrome wallet vault v1');

function passwordBytes(password) {
  const bytes = typeof password === 'string' ? encoder.encode(password) : new Uint8Array();
  if (bytes.length < 12 || bytes.length > 1024) {
    throw new Error('Use a wallet password of at least 12 bytes.');
  }
  return bytes;
}

async function deriveKey(password, salt, usage) {
  const material = await crypto.subtle.importKey('raw', passwordBytes(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({
    name: 'PBKDF2', hash: 'SHA-256', salt, iterations,
  }, material, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

function bytes(value, size) {
  if (!Array.isArray(value) || (size !== undefined && value.length !== size) ||
      !value.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
    throw new Error('Invalid encrypted wallet.');
  }
  return Uint8Array.from(value);
}

export async function sealMnemonic(mnemonic, password) {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, 'encrypt');
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: context }, key, encoder.encode(mnemonic));
  return { version, salt: Array.from(salt), iv: Array.from(iv), sealed: Array.from(new Uint8Array(sealed)) };
}

export async function openMnemonic(vault, password) {
  if (vault?.version !== version) throw new Error('Unsupported encrypted wallet version.');
  const iv = bytes(vault.iv, 12);
  const key = await deriveKey(password, bytes(vault.salt, 32), 'decrypt');
  try {
    const mnemonic = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: context }, key, bytes(vault.sealed));
    return new TextDecoder().decode(mnemonic);
  } catch {
    throw new Error('The wallet could not be unlocked. Check your password.');
  }
}
