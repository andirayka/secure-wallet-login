// Proves both login modes on an emulator with the release APK. The assertions read the server's records.
//
// Needs one running emulator with root (any image without Google Play), no screen lock PIN and no
// fingerprint. DEVICE selects the emulator. It sets a screen lock and fingerprints, and removes both
// on exit, also after a failure.
//
// --screenshots uses build/screenshots.apk (built with -PallowScreenshots=true) and saves docs/images.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import { adb, enrolFingerprint, finger, lockDevice, nodes, screencap, see, shell, tap, tapNode, texts, waitFor } from './device.mjs';

const ROOT = path.join(import.meta.dirname, '..');
const SCREENSHOTS = process.argv.includes('--screenshots');
const APK = path.join(ROOT, SCREENSHOTS ? 'build/screenshots.apk' : 'android/app/build/outputs/apk/release/app-release.apk');
const IMAGES = path.join(ROOT, 'docs/images');
const EVIDENCE = path.join(ROOT, 'docs/evidence');
const APP = 'com.andirayka.securewalletlogin';
const PORT = 4107;
const SERVER = `http://127.0.0.1:${PORT}`;
const WALLET_PIN = '493817';
const TTL_MS = 15_000;
const PROMPT = /^Unlock Demo Wallet$/;

const lines = [];
function say(line = '') {
  console.log(line);
  lines.push(line);
}
const pass = (line) => say(`  PASS  ${line}`);
const note = (line) => say(`        ${line}`);

// ---------- server
let server;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wallet-'));
const eventsFile = path.join(tmp, 'events.jsonl');
const events = () =>
  fs.existsSync(eventsFile) ? fs.readFileSync(eventsFile, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)) : [];
const names = (list) => list.map((e) => e.event);
const records = []; // Every server's records, for the evidence file.
const keepRecords = () => records.push(...events().map((event) => JSON.stringify(event)));

async function stopServer() {
  if (!server || server.exitCode !== null || server.signalCode) return;
  server.kill();
  await once(server, 'exit');
}
/** A new server with no enrolment and no records. */
async function startServer() {
  await stopServer();
  keepRecords();
  fs.rmSync(eventsFile, { force: true });
  server = spawn(process.execPath, [path.join(ROOT, 'server/index.mjs')], {
    env: { ...process.env, PORT: String(PORT), WALLET_PIN, CHALLENGE_TTL_MS: String(TTL_MS), EVENTS_FILE: eventsFile },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await Promise.race([
    once(server.stdout, 'data'),
    once(server, 'exit').then(() => assert.fail(`The server did not start. Is port ${PORT} in use?`)),
  ]);
  server.stdout.resume();
}
/** Waits for the record `event` among those after `from`, and returns all of those. */
const recorded = (from, event) =>
  waitFor(`a "${event}" record`, () => {
    const after = events().slice(from);
    return names(after).includes(event) && after;
  });
async function post(route, body) {
  const response = await fetch(SERVER + route, { method: 'POST', body: JSON.stringify(body) });
  return { status: response.status, ...(await response.json()) };
}

// ---------- app
const openApp = () => shell(`am start -W -n ${APP}/.MainActivity`);
async function freshApp() {
  shell(`pm clear ${APP}`);
  await startServer();
  openApp();
  await see(/^Demo Wallet$/);
}
const isSecure = () => {
  const window = shell('dumpsys window windows')
    .split(/(?=Window #\d+ )/)
    .find((block) => block.includes(`${APP}/${APP}.MainActivity`));
  assert.ok(window, 'the app window should exist');
  return /\bfl=[^\n]*\bSECURE\b/.test(window);
};
async function screenshot(name) {
  if (!SCREENSHOTS) return;
  await sleep(700);
  fs.writeFileSync(path.join(IMAGES, `${name}.png`), screencap());
}
async function typePin(pin) {
  tapNode(await waitFor('the PIN field', () => nodes().find((node) => node.id === 'pin')));
  shell(`input text ${pin}`);
  await tap('confirm');
}
async function openPrompt() {
  await tap('unlock');
  await see(PROMPT);
  await sleep(500); // The sensor starts listening just after the prompt is drawn.
}
async function walletOpened(from, via) {
  const after = await recorded(from, 'wallet_opened');
  assert.equal(after.find((e) => e.event === 'wallet_opened').via, via);
  await see(/^IDR 1,250,000$/);
  // In a normal build the window is secure exactly while the wallet is on it.
  assert.equal(isSecure(), !SCREENSHOTS, 'FLAG_SECURE on the wallet screen');
  return after;
}
async function lock() {
  await tap('lock');
  await see(/^Demo Wallet$/);
  await waitFor('FLAG_SECURE to be cleared', () => !isSecure(), 5000);
}
/** Nothing reaches the server for a while, and no prompt is on screen. */
async function assertQuiet(from, allowed = []) {
  await sleep(3000);
  assert.deepEqual(names(events().slice(from)), allowed);
  assert.ok(!texts().some((text) => PROMPT.test(text)), 'no prompt should be open');
}
async function setUp(mode) {
  await tap(`mode-${mode}`);
  await tap('unlock');
  await see(/^Set up fingerprint login$/);
  await typePin(WALLET_PIN);
  await see(/^Fingerprint login is set up\.$/);
}
function assertNoPinOnPhone() {
  const uid = /appId=(\d+)/.exec(shell(`dumpsys package ${APP}`))?.[1];
  assert.ok(uid);
  const log = adb('logcat', '-d', `--uid=${uid}`);
  assert.ok(log.length > 0, 'the log check needs a log to read');
  assert.ok(!log.includes(WALLET_PIN), 'the PIN is in the app log');
  assert.equal(shell(`su 0 grep -r -l ${WALLET_PIN} /data/data/${APP} || true`), '');
  pass('the wallet PIN is not in the app log or in any file of the app');
}

const scenarios = [
  async function noBiometric() {
    say('\nNO BIOMETRIC  A screen lock PIN but no fingerprint');
    await freshApp();
    for (const mode of ['naive', 'safe']) {
      await tap(`mode-${mode}`);
      await tap('unlock');
      await see(/^No fingerprint on this phone$/);
      if (mode === 'safe') await screenshot('no-fingerprint');
      await assertQuiet(0);
      await tap('back');
      pass(`${mode}: refused with an explanation, and no request reached the server`);
    }
  },

  async function control() {
    say('\nCONTROL  One fingerprint: both modes open the wallet');
    await enrolFingerprint(1);
    note('enrolled fingerprint 1');
    await freshApp();

    await setUp('naive');
    let from = events().length;
    await openPrompt();
    finger(2);
    await sleep(2000);
    assert.equal(events().length, from);
    await see(PROMPT);
    pass('a finger that is not enrolled (2) does nothing');
    finger(1);
    await walletOpened(from, 'stored_token');
    pass('naive: finger 1 opens the wallet with the stored token');
    await screenshot('naive-wallet');
    if (!SCREENSHOTS) {
      fs.writeFileSync(path.join(IMAGES, 'flag-secure.png'), screencap());
      pass('the wallet window has FLAG_SECURE (docs/images/flag-secure.png is what a screen capture gets)');
    }
    await lock();

    await setUp('safe');
    const enrolled = events().find((e) => e.event === 'enrolled');
    note(`KeyInfo of the new key: ${JSON.stringify(enrolled.keyInfo)}`);
    assert.equal(enrolled.keyInfo.authRequired, true);
    assert.ok(enrolled.keyInfo.authValiditySeconds <= 0, 'one biometric per use');
    // Not asserted: KeyInfo also said invalidatedByEnrollment=true for a key built with false (see
    // docs/evidence/deliberate-break.txt). Only adding a finger, below, proves that rule.
    await screenshot('safe-locked');
    from = events().length;
    await openPrompt();
    finger(1);
    const after = await walletOpened(from, 'signature');
    assert.deepEqual(names(after), ['challenge', 'login_ok', 'wallet_opened']);
    assert.equal(after[1].keyId, enrolled.keyId);
    pass(`safe: finger 1 signs the challenge, the server verifies it with key ${enrolled.keyId}`);
    await screenshot('safe-wallet');
    await lock();
    assertNoPinOnPhone();
  },

  async function secondFingerprint() {
    say('\nSECOND FINGERPRINT  Someone who knows the screen lock PIN adds their finger');
    const oldKey = events().find((e) => e.event === 'enrolled').keyId;
    shell(`am force-stop ${APP}`);
    await enrolFingerprint(2);
    note('enrolled fingerprint 2 in Android Settings');
    openApp();

    let from = events().length;
    await tap('mode-naive');
    await openPrompt();
    finger(2);
    let after = await walletOpened(from, 'stored_token');
    assert.deepEqual(names(after), ['wallet_opened']);
    pass('naive: the new finger opens the wallet');
    await lock();

    from = events().length;
    await tap('mode-safe');
    await tap('unlock');
    await see(/^Fingerprints changed$/);
    await screenshot('fingerprints-changed');
    await assertQuiet(from);
    pass('safe: refused, explains why, and asks for the wallet PIN. No prompt, no request');

    await typePin('000000');
    await see(/^Wrong PIN\. Tries left: 4$/);
    await screenshot('wrong-pin');
    await assertQuiet(from, ['pin_rejected']);
    pass('a wrong PIN enrols nothing');

    from = events().length;
    await typePin(WALLET_PIN);
    await see(/^Fingerprint login is set up\.$/);
    const enrolled = events().slice(from).find((e) => e.event === 'enrolled');
    assert.equal(enrolled.replaced, oldKey);
    assert.notEqual(enrolled.keyId, oldKey);
    pass(`the right PIN enrols a new key ${enrolled.keyId}, which replaces ${oldKey}`);

    from = events().length;
    await openPrompt();
    finger(2);
    after = await walletOpened(from, 'signature');
    assert.equal(after.find((e) => e.event === 'login_ok').keyId, enrolled.keyId);
    pass('safe: after the PIN, finger 2 signs in with the new key');
    await lock();
  },

  async function replay() {
    say('\nREPLAY  The answer the phone just sent, sent again');
    const { challengeId, signature } = events().findLast((e) => e.event === 'login_ok');
    const from = events().length;
    assert.deepEqual(await post('/login', { challengeId, signature }), { status: 401, error: 'replayed' });
    assert.equal(events()[from].reason, 'replayed');
    pass('the server rejects it: replayed');
  },

  async function otherKey() {
    say('\nANOTHER KEY  A fresh challenge, signed by a key that was not enrolled (made on this computer)');
    const { challengeId, challenge } = await post('/challenge', {});
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const signature = sign('sha256', Buffer.from(challenge, 'base64'), privateKey).toString('base64');
    const from = events().length;
    assert.deepEqual(await post('/login', { challengeId, signature }), { status: 401, error: 'bad_signature' });
    assert.equal(events()[from].reason, 'bad_signature');
    pass('the server rejects it: bad_signature');
  },

  async function expired() {
    say(`\nEXPIRED  The finger arrives after the challenge's ${TTL_MS / 1000} s`);
    const from = events().length;
    await openPrompt();
    await recorded(from, 'challenge');
    await sleep(TTL_MS + 1000);
    finger(1);
    const after = await recorded(from, 'login_rejected');
    assert.deepEqual(names(after), ['challenge', 'login_rejected']);
    assert.equal(after[1].reason, 'expired');
    await see(/^That took too long\. Try again\.$/);
    pass('the phone signed, and the server rejected it: expired');
  },

  async function cancel() {
    say('\nCANCEL  The prompt is closed with its Cancel button');
    for (const [mode, expected] of [['safe', ['challenge']], ['naive', []]]) {
      await tap(`mode-${mode}`);
      const from = events().length;
      await openPrompt();
      tapNode(await see(/^Cancel$/));
      await see(/^Cancelled\.$/);
      await assertQuiet(from, expected);
      pass(`${mode}: the wallet stays closed, and no login and no wallet read reached the server`);
    }
  },

  async function wrongPins() {
    say('\nTOO MANY WRONG PINS');
    await freshApp();
    await tap('mode-safe');
    await tap('unlock');
    await see(/^Set up fingerprint login$/);
    for (let left = 4; left > 0; left -= 1) {
      await typePin('000000');
      await see(new RegExp(`^Wrong PIN\\. Tries left: ${left}$`));
    }
    await typePin('000000');
    await see(/^Wallet PIN locked$/);
    await screenshot('pin-locked');
    await tap('back');
    await tap('unlock');
    await see(/^Set up fingerprint login$/);
    await typePin(WALLET_PIN);
    await see(/^Wallet PIN locked$/);
    assert.deepEqual(
      events().map((e) => [e.event, e.attemptsLeft ?? e.reason]),
      [...[4, 3, 2, 1, 0].map((left) => ['pin_rejected', left]), ['pin_refused', 'locked']],
    );
    pass('after 5 wrong PINs the right one is refused too, and no key or token was ever enrolled');
    assertNoPinOnPhone();
  },
];

// ---------- run
const versions = (name) => JSON.parse(fs.readFileSync(path.join(ROOT, 'node_modules', name, 'package.json'), 'utf8')).version;
let restoreLock;
let cleaned = false;
/** Removes the screen lock and fingerprints, also after a failure or Ctrl-C. */
function cleanUp() {
  if (cleaned) return true;
  cleaned = true;
  try {
    for (const command of [`pm uninstall ${APP}`, 'input keyevent KEYCODE_HOME']) shell(`${command} || true`);
    adb('reverse', '--remove', `tcp:${PORT}`);
  } catch {}
  try {
    restoreLock?.();
    if (restoreLock) say('\nCLEAN UP  screen lock PIN removed, 0 fingerprints enrolled, app uninstalled');
    return true;
  } catch (error) {
    say(`\nCLEAN UP FAILED  ${error.message}\nRemove by hand: adb shell locksettings clear --old 1111`);
    return false;
  }
}
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => {
    cleanUp();
    server?.kill();
    process.exit(130);
  });
}

let failed = true;
try {
  fs.mkdirSync(IMAGES, { recursive: true });
  fs.mkdirSync(EVIDENCE, { recursive: true });
  say(`date      ${new Date().toISOString()}`);
  say(`device    ${shell('getprop ro.product.model')} (emulator), API ${shell('getprop ro.build.version.sdk')}, ${shell('getprop ro.build.fingerprint')}`);
  say(
    `build     release APK${SCREENSHOTS ? ' with allowScreenshots=true' : ''}, expo ${versions('expo')}, react-native ${versions('react-native')}, ` +
      `expo-secure-store ${versions('expo-secure-store')}, androidx.biometric 1.1.0`,
  );
  say(`server    local stand-in, challenge lifetime ${TTL_MS / 1000} s, 5 PIN tries`);
  restoreLock = lockDevice();
  shell('input keyevent KEYCODE_WAKEUP');
  shell('wm dismiss-keyguard');
  adb('install', '-r', APK);
  adb('reverse', `tcp:${PORT}`, `tcp:${PORT}`);
  for (const scenario of scenarios) await scenario();
  say(`\nALL ${scenarios.length} SCENARIOS PASSED`);
  failed = false;
} catch (error) {
  say(`\nFAILED  ${error.stack}`);
  try {
    say(`screen  ${JSON.stringify(texts())}`);
  } catch {}
  say(events().map((event) => JSON.stringify(event)).join('\n'));
} finally {
  if (!cleanUp()) failed = true;
  await stopServer();
  keepRecords();
  fs.rmSync(tmp, { recursive: true, force: true });
  if (!failed && !SCREENSHOTS) {
    fs.writeFileSync(path.join(EVIDENCE, 'emulator-run.txt'), lines.join('\n') + '\n');
    fs.writeFileSync(path.join(EVIDENCE, 'server-records.jsonl'), records.join('\n') + '\n');
  }
}
process.exit(failed ? 1 : 0);
