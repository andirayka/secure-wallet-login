# Threat model

**What is protected:** opening the wallet account on the server.

**The claim:** in safe mode, the server opens the wallet only for a signature over a fresh challenge, made by
the enrolled key. On the phone, Android Keystore lets that key sign only after a strong biometric, once per
signature, and disables it when a new biometric is enrolled.

The claim is about an unmodified Android. It is not a claim that the server can check how the key is stored:
see "No key attestation" below.

## Protects against

| Threat | Why it fails | Evidence |
| --- | --- | --- |
| Someone who knows the screen lock PIN adds their own finger | The key is disabled. A new one needs the wallet PIN | Emulator run |
| A captured login answer is sent again | Each challenge accepts one answer | Emulator run, unit test |
| An answer arrives late | Challenges expire | Emulator run, unit test |
| A signature from another key | It does not verify against the enrolled public key | Emulator run (key made on the computer), unit test |
| Guessing the wallet PIN through the server | Locked after 5 wrong tries | Emulator run, unit test |
| A screenshot or screen recording of the wallet | `FLAG_SECURE` | Emulator run: the capture is black |
| Stealing the server's key list | It holds public keys only | By design, not tested |
| Copying the app's files to another phone | The private key is not in them and cannot be exported | Android Keystore design, not tested |
| Code in the app pretending the fingerprint matched | There is no yes/no to fake: without Keystore's signature the server refuses | By design, not tested with a hooking tool |

The naive mode fails the first row, and by design also the last: it is a boolean and a stored bearer token.

## Does not protect against

- **A rooted or otherwise compromised phone.** An attacker who controls the app can wait for the real user's
  finger and have it sign the attacker's challenge (the prompt does not show what is signed), or take the
  session token after login. With a software-backed key, as on the emulator here, root may also be able to
  extract or misuse the key itself.
- **Malware with accessibility access.** It cannot produce a fingerprint, but after the user unlocks the
  wallet it can read the screen and tap buttons. `FLAG_SECURE` stops captures, not accessibility: the verify
  script itself reads the balance through the accessibility tree while the flag is set.
- **A stolen wallet PIN.** Whoever has it can enrol a key of their own, from any phone or computer. This
  server does not notify the user or bind the account to a device.
- **A finger that was enrolled before login was set up.** The key accepts every strong biometric the phone
  has at that moment, and any enrolled later only after the PIN. It cannot name one particular finger.
- **Coercion**, or someone using the finger of a sleeping user.
- **The network.** This demo uses plain HTTP to a local server. A real app needs TLS.

## Weak points of this demo

- **No key attestation.** The server accepts any P-256 public key from someone with the PIN. It records what
  the phone says about its key, but cannot check it.
- **The PIN lock is also a denial of service.** Five wrong tries from anyone lock the account, and only a
  server restart unlocks it. A real service needs delays, per-device limits and a recovery path.
- **The wallet stays open** until "Lock" is tapped or the process ends.
- **The naive token never expires.** That is part of the bad design it shows.
