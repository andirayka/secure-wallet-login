import { createHash, createPublicKey, randomBytes, randomUUID, scryptSync, timingSafeEqual, verify } from 'node:crypto';
import http from 'node:http';

export const MAX_PIN_ATTEMPTS = 5;
const TICKET_TTL_MS = 60_000;
const SESSION_TTL_MS = 5 * 60_000;

/**
 * A local stand-in for a wallet backend: one fake account, state in memory, no TLS.
 *
 * Every decision is reported to `onEvent`. These records are what the tests assert on.
 * A record never contains a PIN or a token.
 */
export function createWalletServer({ pin, challengeTtlMs = 60_000, now = Date.now, onEvent = () => {} }) {
  const salt = randomBytes(16);
  const pinHash = scryptSync(pin, salt, 32);
  let failedPins = 0;
  let deviceKey = null; // { id, publicKey }: one enrolled phone key, replaced on re-enrolment
  const tickets = new Map(); // ticket -> expiresAt
  const challenges = new Map(); // challengeId -> { challenge, expiresAt, used }
  const sessions = new Map(); // token -> { via, keyId, expiresAt }

  const log = (event) => onEvent({ time: now(), ...event });
  const newToken = () => randomBytes(32).toString('base64url');

  function session(via, keyId, ttl) {
    const token = newToken();
    sessions.set(token, { via, keyId, expiresAt: now() + ttl });
    return token;
  }

  /** A ticket is the only way to enrol, and it is bought with the PIN. */
  function checkPin(candidate) {
    if (failedPins >= MAX_PIN_ATTEMPTS) {
      log({ event: 'pin_refused', reason: 'locked' });
      return [423, { error: 'locked' }];
    }
    if (typeof candidate !== 'string' || !timingSafeEqual(scryptSync(candidate, salt, 32), pinHash)) {
      failedPins += 1;
      const attemptsLeft = MAX_PIN_ATTEMPTS - failedPins;
      log({ event: 'pin_rejected', attemptsLeft });
      return attemptsLeft > 0 ? [401, { error: 'wrong_pin', attemptsLeft }] : [423, { error: 'locked' }];
    }
    failedPins = 0;
    const ticket = newToken();
    tickets.set(ticket, now() + TICKET_TTL_MS);
    log({ event: 'pin_accepted' });
    return [200, { ticket }];
  }

  function useTicket(ticket) {
    const expiresAt = tickets.get(ticket);
    tickets.delete(ticket);
    return expiresAt !== undefined && now() < expiresAt;
  }

  function enrol({ ticket, publicKey, keyInfo }) {
    if (!useTicket(ticket)) return [401, { error: 'bad_ticket' }];
    let key;
    try {
      key = createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' });
    } catch {
      return [400, { error: 'bad_key' }];
    }
    if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return [400, { error: 'bad_key' }];
    const id = createHash('sha256').update(key.export({ format: 'der', type: 'spki' })).digest('hex').slice(0, 16);
    // keyInfo is what the phone says about its own key. Without key attestation the server cannot check it.
    log({ event: 'enrolled', keyId: id, replaced: deviceKey?.id ?? null, keyInfo });
    deviceKey = { id, publicKey: key };
    // A session signed by the old key must not outlive it.
    for (const [token, { via }] of sessions) if (via === 'signature') sessions.delete(token);
    return [200, { keyId: id }];
  }

  function newChallenge() {
    const challengeId = randomUUID();
    const challenge = randomBytes(32);
    const expiresAt = now() + challengeTtlMs;
    challenges.set(challengeId, { challenge, expiresAt, used: false });
    log({ event: 'challenge', challengeId });
    return [200, { challengeId, challenge: challenge.toString('base64'), expiresAt }];
  }

  function login({ challengeId, signature }) {
    const reject = (reason) => {
      log({ event: 'login_rejected', reason, challengeId });
      return [401, { error: reason }];
    };
    const entry = challenges.get(challengeId);
    if (!entry) return reject('unknown_challenge');
    if (entry.used) return reject('replayed');
    // Spent by the first answer, right or wrong.
    entry.used = true;
    if (now() >= entry.expiresAt) return reject('expired');
    if (!deviceKey) return reject('not_enrolled');
    if (typeof signature !== 'string' || !verify('sha256', entry.challenge, deviceKey.publicKey, Buffer.from(signature, 'base64'))) {
      return reject('bad_signature');
    }
    // The signature is safe to record: its challenge is already spent. The verify script replays it.
    log({ event: 'login_ok', challengeId, keyId: deviceKey.id, signature });
    return [200, { token: session('signature', deviceKey.id, SESSION_TTL_MS) }];
  }

  /** The naive design: a long-lived token that the phone stores and "protects" with a prompt. */
  function enrolNaive({ ticket }) {
    if (!useTicket(ticket)) return [401, { error: 'bad_ticket' }];
    log({ event: 'naive_token_issued' });
    return [200, { token: session('stored_token', null, Infinity) }];
  }

  function wallet(authorization) {
    const found = sessions.get(authorization?.replace(/^Bearer /, ''));
    if (!found || now() >= found.expiresAt) {
      log({ event: 'wallet_rejected' });
      return [401, { error: 'bad_session' }];
    }
    log({ event: 'wallet_opened', via: found.via, keyId: found.keyId });
    return [200, { owner: 'Demo User', balance: 'IDR 1,250,000', via: found.via }];
  }

  const routes = {
    'POST /pin': (body) => checkPin(body.pin),
    'POST /enrol': enrol,
    'POST /challenge': newChallenge,
    'POST /login': login,
    'POST /naive/enrol': enrolNaive,
    'GET /wallet': (_, req) => wallet(req.headers.authorization),
  };

  return http.createServer(async (req, res) => {
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const route = routes[`${req.method} ${req.url}`];
    if (!route) return reply(404, { error: 'not_found' });
    let body;
    try {
      let text = '';
      for await (const chunk of req) {
        text += chunk;
        if (text.length > 10_000) return reply(413, { error: 'too_large' });
      }
      body = JSON.parse(text || '{}') ?? {};
    } catch {
      return reply(400, { error: 'bad_json' });
    }
    reply(...route(body, req));
  });
}
