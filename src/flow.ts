// What happens on "Unlock" and "Confirm PIN". No React and no native imports, so Node can test it.
import type { DeviceKey } from '../modules/device-key';
import type { Api, Wallet } from './api';

export type Mode = 'naive' | 'safe';

export type PinReason = 'first' | 'key_invalidated' | 'key_rejected';

export type Screen =
  | { name: 'locked'; note?: string }
  | { name: 'pin'; reason: PinReason; error?: string }
  | { name: 'pin_locked' }
  | { name: 'no_biometric' }
  | { name: 'wallet'; wallet: Wallet };

export type Deps = {
  deviceKey: DeviceKey;
  api: Api;
  /** Only the naive mode keeps something that opens the wallet on the phone. */
  tokens: { get(): Promise<string | null>; set(token: string): Promise<void> };
};

const PROMPT = 'Unlock Demo Wallet';

export async function unlock(mode: Mode, { deviceKey, api, tokens }: Deps): Promise<Screen> {
  try {
    if (deviceKey.biometricStatus() !== 'ready') return { name: 'no_biometric' };

    if (mode === 'naive') {
      const token = await tokens.get();
      if (!token) return { name: 'pin', reason: 'first' };
      if (!(await deviceKey.confirmBiometric(PROMPT))) return { name: 'locked' };
      return { name: 'wallet', wallet: await api.wallet(token) };
    }

    const status = deviceKey.keyStatus();
    if (status === 'none') return { name: 'pin', reason: 'first' };
    if (status === 'invalidated') return { name: 'pin', reason: 'key_invalidated' };
    const { challengeId, challenge } = await api.challenge();
    const signature = await deviceKey.signChallenge(challenge, PROMPT);
    const { token } = await api.login(challengeId, signature);
    return { name: 'wallet', wallet: await api.wallet(token) };
  } catch (error) {
    return refused(error);
  }
}

/** The PIN buys a ticket first, so no key is replaced for someone who does not know it. */
export async function enrol(mode: Mode, pin: string, reason: PinReason, { deviceKey, api, tokens }: Deps): Promise<Screen> {
  try {
    if (deviceKey.biometricStatus() !== 'ready') return { name: 'no_biometric' };
    const { ticket } = await api.checkPin(pin);
    if (mode === 'naive') await tokens.set((await api.enrolNaive(ticket)).token);
    else await api.enrol(ticket, await deviceKey.createKey());
    return { name: 'locked', note: 'Fingerprint login is set up.' };
  } catch (error) {
    const { code, attemptsLeft } = error as { code?: string; attemptsLeft?: number };
    if (code === 'wrong_pin') return { name: 'pin', reason, error: `Wrong PIN. Tries left: ${attemptsLeft}` };
    return refused(error);
  }
}

/** Every failure ends on a screen without the wallet. */
function refused(error: unknown): Screen {
  const { code, message } = error as { code?: string; message?: string };
  switch (code) {
    case 'ERR_CANCELLED':
      return { name: 'locked', note: 'Cancelled.' };
    // A biometric was added between the status check and the signature.
    case 'ERR_KEY_INVALIDATED':
      return { name: 'pin', reason: 'key_invalidated' };
    case 'bad_signature':
    case 'not_enrolled':
      return { name: 'pin', reason: 'key_rejected' };
    case 'bad_session':
      return { name: 'pin', reason: 'first' };
    case 'locked':
      return { name: 'pin_locked' };
    case 'expired':
      return { name: 'locked', note: 'That took too long. Try again.' };
    default:
      return { name: 'locked', note: `Could not unlock: ${message ?? 'unknown error'}` };
  }
}
