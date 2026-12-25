# secure-wallet-login

"The fingerprint matched" is only a `true` inside your app: add another finger in Settings and it is just as
true. This fake wallet puts that naive login next to one where the fingerprint unlocks a key in Android
Keystore and the server verifies what the key signed.

Android only. Fake wallet, fake money, and a local stand-in server.

| Safe mode | A finger was added | Opened by a signature |
| --- | --- | --- |
| ![Start screen in safe mode](docs/images/safe-locked.png) | ![Refused: fingerprints changed](docs/images/fingerprints-changed.png) | ![The wallet](docs/images/safe-wallet.png) |

The wallet screen sets `FLAG_SECURE`, so these come from a build made with `allowScreenshots=true`. A screen
capture of the normal build is [black](docs/images/flag-secure.png).

## How it works

```
NAIVE    finger ──▶ prompt says "true" ──▶ app reads its stored token ──▶ server: valid token, open
                                           (the server never learns about the finger)

SAFE     Phone                                        Server
 enrol   wallet PIN ─────────────────────────────────▶ check, count tries
         ◀───────────────────────────────────────────── one-time ticket
         Keystore makes a P-256 key that never leaves
         ticket + public key ────────────────────────▶ remember the public key

 login   ◀───────────────────────────────────────────── 32 random bytes, an id, 60 s to answer
         finger ──▶ BiometricPrompt(CryptoObject)
                    Keystore signs these bytes, once
         id + signature ─────────────────────────────▶ unused? in time? verifies? ──▶ session

 a new finger is enrolled ──▶ Keystore disables the key ──▶ back to "enrol"
```

The key is made with these rules ([`DeviceKeyModule.kt`](modules/device-key/android/src/main/java/com/andirayka/devicekey/DeviceKeyModule.kt)):

```kotlin
.setUserAuthenticationRequired(true)
.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) // every use, biometric only
.setInvalidatedByBiometricEnrollment(true)                               // a new finger kills the key
```

| Code | What is in it |
| --- | --- |
| [`modules/device-key`](modules/device-key) | The local Expo module: key, prompt, `KeyInfo`, `FLAG_SECURE` |
| [`src/flow.ts`](src/flow.ts) | What each button does, and which screen each failure ends on |
| [`server/server.mjs`](server/server.mjs) | PIN limit, challenges, signature check |
| [`scripts/verify-emulator.mjs`](scripts/verify-emulator.mjs) | The proof below |

More: [decisions](docs/decisions.md), [threat model](docs/threat-model.md),
[interview notes](docs/interview-notes.md).

## Run and verify

Needs Node 24 or later, JDK 17 and the Android SDK. The app needs Android 12 or later.

```bash
npm install
npm run check        # types, the screen flow and the server
npx expo prebuild --platform android --no-install
(cd android && ./gradlew :app:assembleRelease -PreactNativeArchitectures=arm64-v8a)
npm run verify:emulator
```

`verify:emulator` needs one running emulator with root (an image without Google Play), with no screen lock
PIN and no fingerprint. With several running, set `DEVICE=emulator-5554`. It sets a screen lock, enrols
fingerprints through Android Settings, and removes both at the end, also after a failure. If it is killed with
`SIGKILL`, run `adb shell locksettings clear --old 1111`.

To remake the screenshots:

```bash
(cd android && ORG_GRADLE_PROJECT_allowScreenshots=true ./gradlew :app:assembleRelease -PreactNativeArchitectures=arm64-v8a)
mkdir -p build && cp android/app/build/outputs/apk/release/app-release.apk build/screenshots.apk
npm run verify:emulator -- --screenshots
# Then build again without the option, so the normal APK is secure.
```

To try it by hand: `npm run server`, `adb reverse tcp:4107 tcp:4107`, install the APK. The demo wallet PIN is
`493817`. On an emulator, `adb emu finger touch 1` is the finger.

## Measured results

Raw output: [emulator-run.txt](docs/evidence/emulator-run.txt) and the
[server records](docs/evidence/server-records.jsonl). 25 December 2026, **Android emulator**
(sdk_gphone64_arm64), API 36, release APK, Expo 58.1.5, React Native 0.88.2, expo-secure-store 58.0.4,
androidx.biometric 1.1.0. Challenge lifetime 15 s for this run.

| Scenario | Naive | Safe |
| --- | --- | --- |
| No fingerprint enrolled | Refused, no request | Refused, no request |
| **Control:** the enrolled finger | Opens (stored token) | Opens (signature verified) |
| A finger that is not enrolled | Prompt stays | not run |
| **A second finger is added** | **Opens** | **Refused before any prompt.** Wallet PIN, new key, then opens |
| Prompt cancelled | No wallet read | No login, no wallet read |

| Attack on the server | Result |
| --- | --- |
| The phone's own successful answer, sent again | `replayed` |
| The finger arrives after the challenge expired | `expired` |
| A fresh challenge signed by a key made on the computer | `bad_signature` |
| 5 wrong wallet PINs, then the right one | `locked`, nothing enrolled |

**The key on this emulator is not hardware backed.** `KeyInfo` reported `securityLevel: software` and
`authEnforcedBySecureHardware: false`, with `authValiditySeconds: 0`. The emulator shows that Android applies
the rules. It says nothing about how well a phone protects the key.

To check that the proof can fail, the key logic and the server checks were broken on purpose
([deliberate-break.txt](docs/evidence/deliberate-break.txt)). With
`setInvalidatedByBiometricEnrollment(false)`, the new finger signed in with the old key and the run failed.
**`KeyInfo` still reported `invalidatedByEnrollment: true` for that key**, so reading the flag back is not a
test. Only adding a finger is.

## Known limits

- **No key attestation.** The server cannot check that a public key lives in Keystore with these rules.
  Someone with the wallet PIN can enrol any P-256 key.
- A rooted phone, accessibility malware and a stolen wallet PIN are not covered. See the
  [threat model](docs/threat-model.md).
- The server is a stand-in: one account, state in memory, plain HTTP, no rate limit beyond the PIN count.
  Restarting it forgets the enrolled key and unlocks the PIN.
- Only one device key per account. Enrolling replaces it.
- Removing all fingerprints or the screen lock also destroys the key, according to the Android documentation.
  Not tested here.
- Tested on API 36 only. `minSdkVersion` is 31, and Android 12 to 15 were not run.
- The Kotlin module has no unit tests: it is calls into Keystore, and the emulator run is its test.

### Not yet checked on a phone

The verify script cannot run on a phone, which has no root and no `emu finger`. By hand, with
`npm run server`, `adb reverse tcp:4107 tcp:4107` and `adb install -r` of the release APK:

1. **Safe:** set up with PIN `493817`. In the server's `enrolled` line, note `securityLevel` and
   `authEnforcedBySecureHardware`.
2. Unlock in both modes.
3. Add a fingerprint in Settings. **Naive:** the new finger should open the wallet. **Safe:** "Fingerprints
   changed" should appear with no prompt.
4. Enter the PIN and unlock with the new finger.
5. Cancel a prompt, then try a screenshot of the wallet, which Android should block.
6. Remove the added fingerprint.

## License

MIT
