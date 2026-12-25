import { requireNativeModule } from 'expo';

/** What Android Keystore reports about the key it just made. */
export type KeyInfo = {
  securityLevel: 'strongbox' | 'trusted_environment' | 'software' | 'unknown_secure' | 'unknown';
  authRequired: boolean;
  authValiditySeconds: number;
  authEnforcedBySecureHardware: boolean;
  invalidatedByEnrollment: boolean;
};

export type DeviceKey = {
  biometricStatus(): 'ready' | 'none_enrolled' | 'unavailable';
  keyStatus(): 'none' | 'ready' | 'invalidated';
  /** Makes a new non-exportable P-256 key, replacing the old one. Returns the public half (SPKI, base64). */
  createKey(): Promise<{ publicKey: string; keyInfo: KeyInfo }>;
  /** Shows a prompt and resolves with true. No key is involved. */
  confirmBiometric(title: string): Promise<boolean>;
  /** Shows a prompt that unlocks the key for one signature over the base64 challenge. */
  signChallenge(challenge: string, title: string): Promise<string>;
  /** Sets FLAG_SECURE on the window. */
  setScreenSecure(secure: boolean): Promise<void>;
};

export default requireNativeModule<DeviceKey>('DeviceKey');
