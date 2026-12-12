const element = (id) => document.getElementById(id);
let state;
let restoring = false;
let lastPreviews = '';
let paymentRefreshRunning = false;

async function call(method, args = {}) {
  const reply = await chrome.runtime.sendMessage({ channel: 'wallet-ui', method, ...args });
  if (reply?.ok !== true) throw new Error(reply?.error?.message ?? 'The extension did not respond.');
  return reply.value;
}

function action(button, handler) {
  button.disabled = true;
  element('message').textContent = '';
  return Promise.resolve().then(handler).catch((error) => {
    element('message').textContent = error.message;
  }).finally(async () => {
    button.disabled = false;
    try {
      await refresh();
    } catch (error) {
      element('message').textContent = error.message;
    }
  });
}

async function refresh() {
  state = await call('status');
  element('wallet-status').textContent = state.unlocked ? 'Unlocked' : state.initialized ? 'Locked' : 'Set up your wallet';
  element('unlock-form').hidden = state.unlocked;
  element('unlocked').hidden = !state.unlocked;
  element('restore-toggle').hidden = state.initialized;
  element('restore-toggle').textContent = restoring ? 'Create a wallet' : 'Restore wallet';
  element('restore-fields').hidden = !restoring || state.initialized;
  element('unlock').textContent = state.initialized ? 'Unlock' : restoring ? 'Restore' : 'Create wallet';
  element('request-status').textContent = state.requests.length
    ? 'Allow the sites you recognize to read wallet data.'
    : 'No pending site requests.';
  const requests = state.requests.map((origin) => {
    const item = document.createElement('li');
    item.textContent = origin;
    const allow = document.createElement('button');
    allow.type = 'button';
    allow.textContent = 'Allow reads';
    allow.onclick = () => action(allow, () => call('grant', { origin }));
    item.append(allow);
    return item;
  });
  element('requests').replaceChildren(...requests);
  element('height').textContent = state.height.toLocaleString();
  const grants = state.origins.map((origin) => {
    const item = document.createElement('li');
    item.textContent = origin;
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = 'Disconnect';
    remove.onclick = () => action(remove, () => call('revoke', { origin }));
    item.append(remove);
    return item;
  });
  element('grants').replaceChildren(...grants);
}

function paymentCard({ origin, address, satoshis, fee, description, outputDescription, callerSatoshis, outputs, txid }, buttons) {
  const card = document.createElement('article');
  const details = document.createElement('dl');
  const fields = [['Site', origin], ['Description', description]];
  if (txid) {
    fields.push(['Transaction', txid]);
    for (const output of outputs) {
      fields.push(
        ['Output', String(output.outputIndex)],
        ['Destination', output.destination || '(empty script)'],
        ['Amount', output.satoshis + ' sats'],
        ['Track in', output.basket ?? 'Wallet balance'],
      );
    }
  } else {
    if (outputs) {
      for (const output of outputs) {
        fields.push(
          ['Output', output.outputDescription],
          ['Recipient or script', output.destination || '(empty script)'],
          ['Amount', output.satoshis + ' sats'],
        );
      }
      if (outputs.length > 1) fields.push(['Total requested', satoshis + ' sats']);
    } else {
      if (outputDescription) fields.push(['Output', outputDescription]);
      fields.push(['Recipient', address], ['Amount', satoshis + ' sats']);
    }
    fields.push(['Miner fee', fee + ' sats']);
    const debit = BigInt(satoshis) + BigInt(fee);
    if (callerSatoshis === undefined) {
      fields.push(['Total debit', debit.toString() + ' sats']);
    } else {
      fields.push(['Caller funding', callerSatoshis + ' sats'],
        ['Wallet balance change', (BigInt(callerSatoshis) - debit).toString() + ' sats']);
    }
  }
  for (const [label, value] of fields) {
    const term = document.createElement('dt');
    const text = document.createElement('dd');
    term.textContent = label;
    text.textContent = value;
    details.append(term, text);
  }
  const controls = document.createElement('div');
  controls.className = 'actions';
  for (const { label, approval, method, args } of buttons) {
    const button = document.createElement('button');
    button.type = 'button';
    if (approval !== undefined) button.dataset.approval = String(approval);
    button.textContent = label;
    button.onclick = () => action(button, async () => {
      await call(method, args);
      await refreshPayments();
    });
    controls.append(button);
  }
  card.append(details, controls);
  return card;
}

async function refreshPayments() {
  if (paymentRefreshRunning) return;
  paymentRefreshRunning = true;
  try {
    const pending = await call('pendingPayments');
    const current = JSON.stringify(pending);
    if (current === lastPreviews) return;
    lastPreviews = current;
    const { reviews, prepared } = pending;
    element('payments').hidden = reviews.length === 0;
    element('prepared-payments').hidden = prepared.length === 0;
    element('payment-list').replaceChildren(...reviews.map((preview) =>
      paymentCard(preview, [
        { label: preview.phase === 'import' ? 'Import transaction' : preview.phase === 'prepare' ? 'Reserve draft inputs' : 'Approve payment',
          approval: true, method: 'reviewPayment', args: { reference: preview.reference, allow: true } },
        { label: 'Decline', approval: false, method: 'reviewPayment', args: { reference: preview.reference, allow: false } },
      ])));
    element('prepared-list').replaceChildren(...prepared.map((draft) =>
      paymentCard(draft, [
        { label: 'Discard draft', method: 'discardPreparedPayment', args: { reference: draft.reference } },
      ])));
  } finally {
    paymentRefreshRunning = false;
  }
}

element('unlock-form').onsubmit = (event) => {
  event.preventDefault();
  void action(element('unlock'), async () => {
    const password = element('password').value;
    const mnemonic = element('restore').value;
    element('password').value = '';
    element('restore').value = '';
    const result = await call(state.initialized ? 'unlock' : restoring ? 'restore' : 'create', { password, mnemonic });
    if (result.mnemonic) {
      element('phrase').textContent = result.mnemonic;
      element('backup').hidden = false;
    }
  });
};
element('restore-toggle').onclick = () => {
  restoring = !restoring;
  void refresh();
};
element('dismiss-phrase').onclick = () => {
  element('phrase').textContent = '';
  element('backup').hidden = true;
};
element('lock').onclick = () => action(element('lock'), async () => {
  await call('lock');
  element('dismiss-phrase').click();
  element('address').textContent = '';
  element('address').hidden = true;
  element('receive-risk').hidden = true;
  element('balance').textContent = '';
});
element('receive').onclick = () => action(element('receive'), async () => {
  const { address, keyId } = await call('showReceiveAddress');
  element('child-key').textContent = keyId;
  element('address').textContent = address;
  element('receive-risk').hidden = false;
  element('address').hidden = false;
});
element('sync-wallet').onclick = () => action(element('sync-wallet'), async () => {
  const balance = await call('syncWallet');
  if (balance) element('balance').textContent = balance.confirmed + ' confirmed / ' + balance.pending + ' pending sats';
});
setInterval(() => void refreshPayments().catch(() => {}), 750);
void refreshPayments().catch(() => {});
element('sync').onclick = () => action(element('sync'), () => call('syncHeaders'));
void refresh().catch((error) => { element('message').textContent = error.message; });
