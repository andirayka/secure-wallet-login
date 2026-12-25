import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import test from 'node:test';

import { createWalletServer, MAX_PIN_ATTEMPTS } from './server.mjs';

const PIN = '493817';
const keyPair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = (key) => key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
/** What the phone does with Signature("SHA256withECDSA"). */
const answer = (key, { challengeId, challenge }) => ({
  challengeId,
  signature: sign('sha256', Buffer.from(challenge, 'base64'), key.privateKey).toString('base64'),
});

async function start(t, options) {
  const events = [];
  let clock = 1_000_000;
  const server = createWalletServer({ pin: PIN, now: () => clock, onEvent: (e) => events.push(e), ...options });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  async function call(path, body, token) {
    const response = await fetch(base + path, {
      method: body ? 'POST' : 'GET',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: body && JSON.stringify(body),
    });
    return { status: response.status, ...(await response.json()) };
  }
  const ticket = async () => (await call('/pin', { pin: PIN })).ticket;
  const enrol = async (key) => call('/enrol', { ticket: await ticket(), publicKey: spki(key) });
  const challenge = () => call('/challenge', {});
  return { call, ticket, enrol, challenge, events, wait: (ms) => (clock += ms) };
}

test('the enrolled key signs a fresh challenge and opens the wallet', async (t) => {
  const { call, enrol, challenge } = await start(t);
  const key = keyPair();
  await enrol(key);
  const { token, status } = await call('/login', answer(key, await challenge()));
  assert.equal(status, 200);
  assert.equal((await call('/wallet', null, token)).via, 'signature');
});

test('a signed answer works once', async (t) => {
  const { call, enrol, challenge } = await start(t);
  const key = keyPair();
  await enrol(key);
  const body = answer(key, await challenge());
  assert.equal((await call('/login', body)).status, 200);
  assert.deepEqual(await call('/login', body), { status: 401, error: 'replayed' });
});

test('a challenge is valid up to, but not at, its expiry time', async (t) => {
  const { call, enrol, challenge, wait } = await start(t, { challengeTtlMs: 1000 });
  const key = keyPair();
  await enrol(key);
  const early = await challenge();
  wait(999);
  assert.equal((await call('/login', answer(key, early))).status, 200);
  const late = await challenge();
  wait(1000);
  assert.equal((await call('/login', answer(key, late))).error, 'expired');
});

test('a signature by another key, over another challenge, or garbage is rejected', async (t) => {
  const { call, enrol, challenge } = await start(t);
  const key = keyPair();
  await enrol(key);
  assert.equal((await call('/login', answer(keyPair(), await challenge()))).error, 'bad_signature');

  const first = await challenge();
  const second = await challenge();
  const moved = { ...answer(key, first), challengeId: second.challengeId };
  assert.equal((await call('/login', moved)).error, 'bad_signature');

  assert.equal((await call('/login', { challengeId: (await challenge()).challengeId, signature: 'x' })).error, 'bad_signature');
  assert.equal((await call('/login', { challengeId: (await challenge()).challengeId })).error, 'bad_signature');
  assert.equal((await call('/login', answer(key, { ...first, challengeId: 'made-up' }))).error, 'unknown_challenge');
});

test('a wrong answer spends the challenge', async (t) => {
  const { call, enrol, challenge } = await start(t);
  const key = keyPair();
  await enrol(key);
  const issued = await challenge();
  await call('/login', answer(keyPair(), issued));
  assert.equal((await call('/login', answer(key, issued))).error, 'replayed');
});

test('nothing is accepted before enrolment', async (t) => {
  const { call, challenge } = await start(t);
  assert.equal((await call('/login', answer(keyPair(), await challenge()))).error, 'not_enrolled');
});

test('re-enrolment retires the old key and its session', async (t) => {
  const { call, enrol, challenge } = await start(t);
  const [oldKey, newKey] = [keyPair(), keyPair()];
  await enrol(oldKey);
  const { token } = await call('/login', answer(oldKey, await challenge()));
  await enrol(newKey);
  assert.equal((await call('/login', answer(oldKey, await challenge()))).error, 'bad_signature');
  assert.equal((await call('/wallet', null, token)).status, 401);
  assert.equal((await call('/login', answer(newKey, await challenge()))).status, 200);
});

test('enrolment needs a ticket from the PIN, once, and not after it expired', async (t) => {
  const { call, ticket, wait } = await start(t);
  const publicKey = spki(keyPair());
  assert.equal((await call('/enrol', { publicKey })).error, 'bad_ticket');
  const used = await ticket();
  assert.equal((await call('/enrol', { ticket: used, publicKey })).status, 200);
  assert.equal((await call('/enrol', { ticket: used, publicKey })).error, 'bad_ticket');
  const old = await ticket();
  wait(60_000);
  assert.equal((await call('/enrol', { ticket: old, publicKey })).error, 'bad_ticket');
});

test('only a P-256 public key can be enrolled', async (t) => {
  const { call, ticket } = await start(t);
  const other = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  assert.equal((await call('/enrol', { ticket: await ticket(), publicKey: spki(other) })).error, 'bad_key');
  assert.equal((await call('/enrol', { ticket: await ticket(), publicKey: 'nonsense' })).error, 'bad_key');
});

test(`the wallet PIN locks after ${MAX_PIN_ATTEMPTS} wrong tries, also for the right PIN`, async (t) => {
  const { call } = await start(t);
  for (let left = MAX_PIN_ATTEMPTS - 1; left > 0; left -= 1) {
    assert.deepEqual(await call('/pin', { pin: '000000' }), { status: 401, error: 'wrong_pin', attemptsLeft: left });
  }
  assert.equal((await call('/pin', { pin: '000000' })).status, 423);
  assert.deepEqual(await call('/pin', { pin: PIN }), { status: 423, error: 'locked' });
});

test('the right PIN resets the count before the limit', async (t) => {
  const { call } = await start(t);
  for (let i = 0; i < MAX_PIN_ATTEMPTS - 1; i += 1) await call('/pin', { pin: '000000' });
  assert.equal((await call('/pin', { pin: PIN })).status, 200);
  assert.equal((await call('/pin', { pin: '000000' })).attemptsLeft, MAX_PIN_ATTEMPTS - 1);
});

test('the naive token opens the wallet from anywhere, with no fingerprint at all', async (t) => {
  const { call, ticket, events } = await start(t);
  const { token } = await call('/naive/enrol', { ticket: await ticket() });
  assert.equal((await call('/wallet', null, token)).via, 'stored_token');
  assert.equal(events.at(-1).event, 'wallet_opened');
});

test('no record holds the PIN or a token', async (t) => {
  const { call, ticket, events } = await start(t);
  const used = await ticket();
  const { token } = await call('/naive/enrol', { ticket: used });
  await call('/wallet', null, token);
  const records = JSON.stringify(events);
  for (const secret of [PIN, used, token]) assert.ok(!records.includes(secret));
});
