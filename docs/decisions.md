# Decisions

## 1. The server verifies a signature over its own challenge

In safe mode the prompt gets a `BiometricPrompt.CryptoObject` around a `Signature`. The fingerprint authorises
that one object, the phone signs 32 random bytes from the server, and the server checks the result
(`DeviceKeyModule.signChallenge`, `login` in `server/server.mjs`).

**Why:** "the fingerprint matched" is a boolean inside the app's own process, and the server never sees it.
A signature is something the server can check, and it is only good once.

**Rejected:**
- *Prompt, then read a stored token* (the naive mode). A newly added finger passes it, and whatever can make
  the boolean true gets the token.
- *A token encrypted with a key that needs authentication*, such as `expo-secure-store` with
  `requireAuthentication`. It is much better than the naive mode, because Keystore is involved. But it still
  releases a long-lived secret that works again from anywhere, and the server cannot tell a fresh login from
  a copy.

## 2. One strong biometric per signature, and a new enrolment disables the key

`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` and `setInvalidatedByBiometricEnrollment(true)`.

**Why:** the person who adds a finger in Settings only needs the screen lock PIN. With invalidation, knowing
that PIN is not enough to open the wallet. `docs/evidence/deliberate-break.txt` shows the same emulator letting
the new finger in when this one flag is off, while `KeyInfo` still claimed it was on.

**Rejected:**
- *A time window* ("valid for 30 seconds after authentication"). The signature would no longer belong to one
  prompt, and if the window also accepts the device credential, the screen lock PIN opens the wallet.
- *Keeping the key after a new enrolment.* Friendlier for someone who adds a second finger, at the price of
  the case above. They type the wallet PIN once instead.

## 3. The PIN is checked by the server and buys a one-time ticket

`POST /pin` returns a ticket, and only then does the app make a key and send its public half with the ticket.

**Why:** the server can count tries, and the phone never stores the PIN or anything derived from it. Because
the ticket comes first, a wrong PIN does not replace the key on the phone.

**Rejected:**
- *Checking the PIN on the phone.* It needs a hash on the phone, and six digits fall to offline guessing.
- *One request with PIN and public key.* The app would have to make the new key before it knows the PIN is
  right, which leaves a key the server has never seen.

## 4. A small module of my own, on Android and AndroidX APIs only

`modules/device-key` is one Kotlin file on `KeyGenParameterSpec`, `KeyInfo` and `androidx.biometric`.

**Why:** the flags on the key are the whole point, so they should be readable in this repo, next to what
`KeyInfo` reports back. It also gives both modes the same prompt: the only difference is the `CryptoObject`.

**Rejected:** `expo-local-authentication`, which answers success or failure and takes no `CryptoObject`. A
third-party signing library, which would hide the decisions this repo is about.

## 5. No key attestation

**Why:** attestation means verifying a certificate chain and revocation status on the server, which is its own
project, and an emulator's chain proves nothing about hardware. The limit is stated instead: the server cannot
know that a public key lives in Keystore with these flags.

**Rejected:** trusting the `KeyInfo` values the app sends. The server only records them.
