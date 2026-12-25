# Interview notes

**1. What is the difference between "the fingerprint matched" and a login bound to the fingerprint?**
The first is a boolean in the app: the prompt succeeded, so the code continues. Nothing cryptographic depends
on it. In the second, the key cannot sign without that authentication, and the server checks the signature.
`confirmBiometric` and `signChallenge` in `modules/device-key/.../DeviceKeyModule.kt` use the same prompt;
the difference is the `CryptoObject`.

**2. Why does a newly added finger open the naive wallet but not the safe one?**
The prompt accepts any biometric enrolled on the phone. The safe key was made with
`setInvalidatedByBiometricEnrollment(true)`, so `initSign` throws `KeyPermanentlyInvalidatedException` before
any prompt is shown (seen on the API 36 emulator). `keyStatus()` turns that into "invalidated", and
`src/flow.ts` asks for the wallet PIN. Reading `KeyInfo` does not prove this rule: it said `true` here even
for a key built with `false` (`docs/evidence/deliberate-break.txt`).

**3. How do you stop a replayed login?**
The server issues 32 random bytes with an id and an expiry, and the first answer spends the challenge, right
or wrong (`login` in `server/server.mjs`). The verify script replays the phone's own successful answer and
gets `replayed`.

**4. Can the server trust that the key is protected by a biometric?**
Not in this project. It gets a public key from someone who knows the PIN. Android key attestation would give
a certificate chain saying where the key lives and how it may be used, and the server would have to verify it.
It is out of scope, see `docs/decisions.md` number 5.

**5. Is the key in secure hardware?**
Not on the emulator: `KeyInfo` reported `securityLevel: software` (`docs/evidence/server-records.jsonl`). On a
phone I expect a trusted environment, but I have not measured it. The app reads `KeyInfo` and sends it at
enrolment, so the server record answers it.

**6. Why is the PIN checked on the server, and where is it stored?**
The server can limit tries and the phone cannot be trusted to. The server keeps a salted scrypt hash. The app
holds the typed PIN in memory until the request is sent; the verify script searches the app's files and log
for it and finds nothing.

**7. What does `FLAG_SECURE` give you, and what not?**
Screenshots and screen recordings of the window come out black. It does not stop an accessibility service
from reading the text: the verify script reads the balance that way. It is set only while the wallet is shown
(`setScreenSecure`, called from `App.tsx`).

**8. What can an attacker still do?**
On a rooted or hooked phone, get the real user to authenticate and use that signature or the session for
something else; with the wallet PIN, enrol a key of their own. The full list is in `docs/threat-model.md`.
