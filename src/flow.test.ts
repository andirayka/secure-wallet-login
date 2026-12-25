import assert from 'node:assert/strict';
import test from 'node:test';

import { enrol, unlock, type Deps } from './flow.ts';

const WALLET = { owner: 'Demo User', balance: 'IDR 1,250,000', via: 'signature' as const };
const fail = (code: string, extra = {}) => async (): Promise<never> => {
  throw Object.assign(new Error(code), { code, ...extra });
};

/** A phone that is set up and a server that agrees. Each test breaks one thing. */
function setup(over: { deviceKey?: Partial<Deps['deviceKey']>; api?: Partial<Deps['api']>; token?: string | null } = {}) {
  const calls: string[] = [];
  const spy =
    <T>(name: string, value: T) =>
    async () => {
      calls.push(name);
      return value;
    };
  let token = over.token === undefined ? 'stored' : over.token;
  const deps: Deps = {
    deviceKey: {
      biometricStatus: () => 'ready',
      keyStatus: () => 'ready',
      createKey: spy('createKey', { publicKey: 'pk', keyInfo: {} as never }),
      confirmBiometric: spy('confirm', true),
      signChallenge: spy('sign', 'sig'),
      setScreenSecure: async () => {},
      ...over.deviceKey,
    },
    api: {
      checkPin: spy('pin', { ticket: 't' }),
      enrol: spy('enrol', {}),
      enrolNaive: spy('enrolNaive', { token: 'naive' }),
      challenge: spy('challenge', { challengeId: 'id', challenge: 'c' }),
      login: spy('login', { token: 'session' }),
      wallet: spy('wallet', WALLET),
      ...over.api,
    },
    tokens: { get: async () => token, set: async (value) => void (token = value) },
  };
  return { deps, calls, token: () => token };
}

test('safe unlock signs a server challenge before it reads the wallet', async () => {
  const { deps, calls } = setup();
  assert.deepEqual(await unlock('safe', deps), { name: 'wallet', wallet: WALLET });
  assert.deepEqual(calls, ['challenge', 'sign', 'login', 'wallet']);
});

test('naive unlock is a yes from the prompt and a stored token', async () => {
  const { deps, calls } = setup();
  assert.equal((await unlock('naive', deps)).name, 'wallet');
  assert.deepEqual(calls, ['confirm', 'wallet']);
});

test('naive unlock opens nothing on a "no"', async () => {
  const { deps, calls } = setup({ deviceKey: { confirmBiometric: async () => false } });
  assert.deepEqual(await unlock('naive', deps), { name: 'locked' });
  assert.deepEqual(calls, []);
});

test('an invalidated key asks for the PIN, with no prompt and no request', async () => {
  const { deps, calls } = setup({ deviceKey: { keyStatus: () => 'invalidated' } });
  assert.deepEqual(await unlock('safe', deps), { name: 'pin', reason: 'key_invalidated' });
  assert.deepEqual(calls, []);
});

test('a key invalidated just before signing is also refused', async () => {
  const { deps, calls } = setup({ deviceKey: { signChallenge: fail('ERR_KEY_INVALIDATED') } });
  assert.deepEqual(await unlock('safe', deps), { name: 'pin', reason: 'key_invalidated' });
  assert.deepEqual(calls, ['challenge']);
});

test('without a key or a token, the PIN comes first', async () => {
  assert.deepEqual(await unlock('safe', setup({ deviceKey: { keyStatus: () => 'none' } }).deps), { name: 'pin', reason: 'first' });
  assert.deepEqual(await unlock('naive', setup({ token: null }).deps), { name: 'pin', reason: 'first' });
});

test('with no biometric enrolled, neither mode asks the server anything', async () => {
  for (const mode of ['naive', 'safe'] as const) {
    const { deps, calls } = setup({ deviceKey: { biometricStatus: () => 'none_enrolled' } });
    assert.deepEqual(await unlock(mode, deps), { name: 'no_biometric' });
    assert.deepEqual(await enrol(mode, '1', 'first', deps), { name: 'no_biometric' });
    assert.deepEqual(calls, []);
  }
});

test('cancelling the prompt sends no login', async () => {
  const { deps, calls } = setup({ deviceKey: { signChallenge: fail('ERR_CANCELLED') } });
  assert.deepEqual(await unlock('safe', deps), { name: 'locked', note: 'Cancelled.' });
  assert.deepEqual(calls, ['challenge']);
});

test('each server refusal leaves the wallet closed', async () => {
  const screen = async (code: string) => unlock('safe', setup({ api: { login: fail(code) } }).deps);
  assert.equal((await screen('expired')).name, 'locked');
  assert.equal((await screen('replayed')).name, 'locked');
  assert.deepEqual(await screen('bad_signature'), { name: 'pin', reason: 'key_rejected' });
  assert.deepEqual(await screen('not_enrolled'), { name: 'pin', reason: 'key_rejected' });
});

test('a wrong PIN makes no key and keeps the reason on screen', async () => {
  const { deps, calls } = setup({ api: { checkPin: fail('wrong_pin', { attemptsLeft: 4 }) } });
  assert.deepEqual(await enrol('safe', '0', 'key_invalidated', deps), {
    name: 'pin',
    reason: 'key_invalidated',
    error: 'Wrong PIN. Tries left: 4',
  });
  assert.deepEqual(calls, []);
});

test('a locked PIN ends on the locked screen', async () => {
  const { deps } = setup({ api: { checkPin: fail('locked') } });
  assert.deepEqual(await enrol('safe', '0', 'first', deps), { name: 'pin_locked' });
});

test('the right PIN enrols a key in safe mode and stores a token in naive mode', async () => {
  const safe = setup({ token: null });
  assert.equal((await enrol('safe', '1', 'first', safe.deps)).name, 'locked');
  assert.deepEqual(safe.calls, ['pin', 'createKey', 'enrol']);
  assert.equal(safe.token(), null);

  const naive = setup({ token: null });
  await enrol('naive', '1', 'first', naive.deps);
  assert.equal(naive.token(), 'naive');
});
