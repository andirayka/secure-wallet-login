// adb helpers for the verify script: read the screen, tap, and set up fingerprints in Android Settings.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';

const serial = process.env.DEVICE ? ['-s', process.env.DEVICE] : [];
export const adb = (...args) =>
  execFileSync('adb', [...serial, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
export const shell = (command) => adb('shell', command).trim();
export const screencap = () => execFileSync('adb', [...serial, 'exec-out', 'screencap', '-p'], { maxBuffer: 64 * 1024 * 1024 });

/** The screen lock of the emulator. Not the wallet PIN. */
export const DEVICE_PIN = '1111';

export async function waitFor(what, check, timeoutMs = 30_000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const value = await check();
    if (value) return value;
    await sleep(200);
  }
  throw new Error(`Timed out after ${timeoutMs} ms: ${what}`);
}

export function nodes() {
  try {
    shell('uiautomator dump /sdcard/wallet-ui.xml');
  } catch {
    return []; // Fails while an animation runs. The caller polls.
  }
  const xml = adb('exec-out', 'cat', '/sdcard/wallet-ui.xml');
  return [...xml.matchAll(/<node [^>]*>/g)].map(([node]) => {
    const get = (name) => (new RegExp(` ${name}="([^"]*)"`).exec(node)?.[1] ?? '').replaceAll('&apos;', "'");
    const [x1, y1, x2, y2] = get('bounds').match(/\d+/g).map(Number);
    return {
      text: get('text'),
      id: get('resource-id'),
      description: get('content-desc'),
      selected: get('selected') === 'true',
      enabled: get('enabled') === 'true',
      x: (x1 + x2) / 2,
      y: (y1 + y2) / 2,
    };
  });
}

export const texts = () => nodes().map((node) => node.text || node.description).filter(Boolean);
export const see = (pattern, timeoutMs) =>
  waitFor(`${pattern} on the screen`, () => nodes().find((node) => pattern.test(node.text)), timeoutMs);
export const tapNode = (node) => shell(`input tap ${node.x} ${node.y}`);
/** By React Native testID. Waits until the button is enabled. */
export async function tap(testId) {
  tapNode(await waitFor(`button ${testId}`, () => nodes().find((node) => node.id === testId && node.enabled)));
}

export const finger = (id) => {
  adb('emu', 'finger', 'touch', String(id));
  adb('emu', 'finger', 'remove');
};

export const fingerprintCount = () => {
  const json = /^\{"service":.*\}$/m.exec(shell('dumpsys fingerprint'))?.[0];
  assert.ok(json, 'dumpsys fingerprint should report the enrolled prints');
  return JSON.parse(json).prints.reduce((sum, user) => sum + user.count, 0);
};

/** Drives the Settings enrolment screens until one more print is stored. */
export async function enrolFingerprint(id, onScreen = () => {}) {
  const before = fingerprintCount();
  shell('am force-stop com.android.settings');
  shell('am start -W -a android.settings.FINGERPRINT_ENROLL');
  const end = Date.now() + 120_000;
  while (Date.now() < end) {
    const all = nodes();
    onScreen(all.map((node) => node.text || node.description).filter(Boolean));
    const button = all.find((node) => /^(more|i agree|agree|next|start|continue|done)$/i.test(node.text) && node.enabled);
    const stored = fingerprintCount() > before;
    if (all.some((node) => /password_entry|lockPassword|pinEntry/.test(node.id))) {
      shell(`input text ${DEVICE_PIN}`);
      shell('input keyevent KEYCODE_ENTER');
    } else if (button) {
      tapNode(button);
      if (stored && /^done$/i.test(button.text)) break;
    } else if (stored) {
      break;
    } else if (all.some((node) => /touch|lift|sensor/i.test(node.text || node.description))) {
      finger(id);
    }
    await sleep(700);
  }
  assert.equal(fingerprintCount(), before + 1, 'one more fingerprint should be enrolled');
  shell('input keyevent KEYCODE_HOME');
  shell('am force-stop com.android.settings');
}

/**
 * The emulator is shared, so this refuses to touch one that already has a lock or a print.
 * Returns the function that puts it back.
 */
export function lockDevice() {
  assert.equal(fingerprintCount(), 0, 'the emulator already has a fingerprint: it is not ours to remove');
  const disabled = shell('locksettings get-disabled');
  shell(`locksettings set-pin ${DEVICE_PIN}`);
  return () => {
    shell('am force-stop com.android.settings');
    // Removing the screen lock also removes every fingerprint. The check below proves it.
    shell(`locksettings clear --old ${DEVICE_PIN}`);
    shell(`locksettings set-disabled ${disabled}`);
    for (let tries = 0; fingerprintCount() > 0 && tries < 20; tries += 1) execFileSync('sleep', ['0.5']);
    assert.equal(fingerprintCount(), 0, 'fingerprints must be gone');
    assert.match(shell('locksettings verify 2>&1'), /verified successfully/, 'the screen lock PIN must be gone');
    assert.equal(shell('locksettings get-disabled'), disabled);
    shell('rm -f /sdcard/wallet-ui.xml');
  };
}
