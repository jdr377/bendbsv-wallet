import assert from 'node:assert/strict';
import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';

export function paymentFixture(publicKeyHex) {
  const publicKey = Buffer.from(publicKeyHex, 'hex');
  const lockingScript = consumer.p2pkhLockScript(consumer.hash160(publicKey).digest).script;
  const output = Buffer.concat([Buffer.from('e80300000000000019', 'hex'), lockingScript]);
  const callerPrivate = Buffer.from('00'.repeat(31) + '02', 'hex');
  const callerPublic = consumer.publicKeyFromPrivate(callerPrivate).publicKey;
  const callerScript = consumer.p2pkhLockScript(consumer.hash160(callerPublic).digest).script;
  const callerOutput = Buffer.concat([Buffer.from('640000000000000019', 'hex'), callerScript]);
  const derivationPrefix = Buffer.from('browser payment').toString('base64');
  const derivationSuffix = Buffer.from('output 7').toString('base64');
  const paymentRemittance = {
    derivationPrefix, derivationSuffix, senderIdentityKey: Buffer.from(callerPublic).toString('hex'),
  };
  const paymentKey = wallet.brc43Derive({
    privateKey: callerPrivate, securityLevel: 2, protocolName: '3241645161d8',
    keyId: derivationPrefix + ' ' + derivationSuffix, counterparty: publicKey, forSelf: false,
  });
  assert.equal(paymentKey.status, 'ok');
  const paymentLock = consumer.p2pkhLockScript(consumer.hash160(paymentKey.publicKey).digest).script;
  const funding = Buffer.concat([
    Buffer.from('0200000001' + '00'.repeat(32) + 'ffffffff03025501ffffffff09', 'hex'),
    output, output, callerOutput, output,
    Buffer.concat([Buffer.from('c80000000000000019', 'hex'), callerScript]),
    callerOutput, callerOutput,
    Buffer.concat([Buffer.from('881300000000000019', 'hex'), paymentLock]),
    Buffer.from('32000000000000000151', 'hex'), Buffer.alloc(4),
  ]);
  const txid = consumer.hash256(funding).digest;
  const sibling = Buffer.alloc(32, 0x99);
  const header = Buffer.alloc(80);
  header.writeUInt32LE(1, 0);
  Buffer.from(consumer.hash256(Buffer.concat([txid, sibling])).digest).copy(header, 36);
  header.writeUInt32LE(1700000000, 68);
  header.writeUInt32LE(0x207fffff, 72);
  let headerId;
  for (let nonce = 0; nonce < 100; nonce += 1) {
    header.writeUInt32LE(nonce, 76);
    const hash = consumer.hash256(header).digest;
    if (hash[31] < 127) {
      headerId = hash;
      break;
    }
  }
  assert.ok(headerId);
  const bump = Buffer.concat([Buffer.from([2, 1, 2, 0, 2]), txid, Buffer.from([1, 0]), sibling]);
  const state = wallet.emptyWalletState();
  const outputState = {
    txid, vout: 0, satoshis: 1000n, lockingScript, basket: Buffer.from('default'), status: 'unspent', tags: [],
  };
  state.outputs.push(outputState);
  const outputScript = Buffer.from('76a914' + 'ab'.repeat(20) + '88ac', 'hex');
  return {
    funding, txid, bump, header, headerId, stateBytes: wallet.encodeWalletState(state),
    secondOutput: { ...outputState, vout: 1 }, thirdOutput: { ...outputState, vout: 3 },
    paymentRemittance, callerPrivate, callerPublic, callerScript, outputScript, displayTxid: Buffer.from(txid).reverse().toString('hex'),
  };
}
