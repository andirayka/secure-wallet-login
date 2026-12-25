import type { KeyInfo } from '../modules/device-key';

// The local stand-in server, reached through `adb reverse`. A real app would need TLS.
const SERVER = 'http://127.0.0.1:4107';

export type Wallet = { owner: string; balance: string; via: 'stored_token' | 'signature' };

/** A refusal from the server, as `{ code }`, the same shape a native error has. */
async function call<T>(path: string, body?: object, token?: string): Promise<T> {
  const response = await fetch(SERVER + path, {
    method: body ? 'POST' : 'GET',
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: body && JSON.stringify(body),
  });
  const json = await response.json();
  if (!response.ok) throw Object.assign(new Error(json.error), { code: json.error, attemptsLeft: json.attemptsLeft });
  return json as T;
}

export const api = {
  checkPin: (pin: string) => call<{ ticket: string }>('/pin', { pin }),
  enrol: (ticket: string, key: { publicKey: string; keyInfo: KeyInfo }) => call('/enrol', { ticket, ...key }),
  enrolNaive: (ticket: string) => call<{ token: string }>('/naive/enrol', { ticket }),
  challenge: () => call<{ challengeId: string; challenge: string }>('/challenge', {}),
  login: (challengeId: string, signature: string) => call<{ token: string }>('/login', { challengeId, signature }),
  wallet: (token: string) => call<Wallet>('/wallet', undefined, token),
};

export type Api = typeof api;
