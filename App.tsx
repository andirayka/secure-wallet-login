import * as SecureStore from 'expo-secure-store';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';

import deviceKey from './modules/device-key';
import { api } from './src/api';
import { enrol, unlock, type Deps, type Mode, type PinReason, type Screen } from './src/flow';

const deps: Deps = {
  deviceKey,
  api,
  // Encrypted at rest, but any code in the app can read it back without a fingerprint.
  tokens: {
    get: () => SecureStore.getItemAsync('wallet-token'),
    set: (token) => SecureStore.setItemAsync('wallet-token', token),
  },
};

const MODES: Record<Mode, { label: string; explain: string }> = {
  naive: { label: 'Naive', explain: 'The prompt only says yes or no. A token saved on the phone opens the wallet.' },
  safe: { label: 'Safe', explain: 'Your fingerprint unlocks a key inside the phone. The server checks what it signs.' },
};

const PIN_SCREENS: Record<PinReason, { title: string; text: string }> = {
  first: { title: 'Set up fingerprint login', text: 'Enter your wallet PIN. The server checks it.' },
  key_invalidated: {
    title: 'Fingerprints changed',
    text: 'A fingerprint was added to this phone after you set up login, so Android disabled your login key. Enter your wallet PIN to make a new one.',
  },
  key_rejected: {
    title: 'Set up again',
    text: 'The server does not accept the login key on this phone. Enter your wallet PIN to make a new one.',
  },
};

export default function App() {
  const [mode, setMode] = useState<Mode>('naive');
  const [screen, setScreen] = useState<Screen>({ name: 'locked' });
  const [pin, setPin] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (screen.name !== 'wallet') deviceKey.setScreenSecure(false);
  }, [screen.name]);

  async function run(next: () => Promise<Screen>) {
    setBusy(true);
    const result = await next();
    // Secure the window first, so the wallet is never drawn on a window that can be captured.
    if (result.name === 'wallet') await deviceKey.setScreenSecure(true);
    setPin('');
    setScreen(result);
    setBusy(false);
  }

  const back = () => setScreen({ name: 'locked' });

  return (
    <View style={styles.page}>
      <StatusBar style="dark" />
      {screen.name === 'locked' && (
        <>
          <Text style={styles.title}>Demo Wallet</Text>
          <View style={styles.modes}>
            {(Object.keys(MODES) as Mode[]).map((key) => (
              <Pressable
                key={key}
                testID={`mode-${key}`}
                accessibilityState={{ selected: key === mode }}
                onPress={() => {
                  setMode(key);
                  back();
                }}
                style={[styles.mode, key === mode && styles.modeOn]}
              >
                <Text style={[styles.modeText, key === mode && styles.modeTextOn]}>{MODES[key].label}</Text>
              </Pressable>
            ))}
          </View>
          <Text style={styles.text}>{MODES[mode].explain}</Text>
          <Button id="unlock" label="Unlock with fingerprint" disabled={busy} onPress={() => run(() => unlock(mode, deps))} />
          {screen.note && <Text style={styles.note}>{screen.note}</Text>}
        </>
      )}

      {screen.name === 'pin' && (
        <>
          <Text style={styles.title}>{PIN_SCREENS[screen.reason].title}</Text>
          <Text style={styles.text}>{PIN_SCREENS[screen.reason].text}</Text>
          <TextInput
            testID="pin"
            style={styles.input}
            value={pin}
            onChangeText={setPin}
            keyboardType="number-pad"
            secureTextEntry
            autoComplete="off"
            importantForAutofill="no"
            maxLength={6}
            placeholder="Wallet PIN"
            placeholderTextColor="#666"
          />
          <Button
            id="confirm"
            label="Confirm PIN"
            disabled={busy || pin.length < 6}
            onPress={() => run(() => enrol(mode, pin, screen.reason, deps))}
          />
          {screen.error && <Text style={styles.error}>{screen.error}</Text>}
          <Button id="back" label="Back" quiet onPress={back} />
        </>
      )}

      {screen.name === 'pin_locked' && (
        <>
          <Text style={styles.title}>Wallet PIN locked</Text>
          <Text style={styles.text}>Too many wrong tries. The server now refuses every PIN for this account, even the right one.</Text>
          <Button id="back" label="Back" quiet onPress={back} />
        </>
      )}

      {screen.name === 'no_biometric' && (
        <>
          <Text style={styles.title}>No fingerprint on this phone</Text>
          <Text style={styles.text}>Add one in Android Settings, then try again. This wallet only accepts a strong biometric.</Text>
          <Button id="back" label="Back" quiet onPress={back} />
        </>
      )}

      {screen.name === 'wallet' && (
        <>
          <Text style={styles.title}>{screen.wallet.owner}</Text>
          <Text style={styles.text}>Balance (made up)</Text>
          <Text style={styles.balance}>{screen.wallet.balance}</Text>
          <Text style={styles.note}>
            {screen.wallet.via === 'signature'
              ? 'Opened by a signature that the server checked.'
              : 'Opened by a token that was saved on this phone.'}
          </Text>
          <Button id="lock" label="Lock" onPress={back} />
        </>
      )}
    </View>
  );
}

function Button(props: { id: string; label: string; onPress: () => void; disabled?: boolean; quiet?: boolean }) {
  return (
    <Pressable
      testID={props.id}
      disabled={props.disabled}
      onPress={props.onPress}
      style={[styles.button, props.quiet && styles.quiet, props.disabled && styles.disabled]}
    >
      <Text style={[styles.buttonText, props.quiet && styles.quietText]}>{props.label}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  page: { flex: 1, backgroundColor: '#fff', paddingHorizontal: 24, paddingTop: 96, gap: 20 },
  title: { fontSize: 32, fontWeight: '800', color: '#111' },
  text: { fontSize: 20, lineHeight: 28, color: '#333' },
  note: { fontSize: 20, lineHeight: 28, fontWeight: '700', color: '#111' },
  error: { fontSize: 20, fontWeight: '700', color: '#b00020' },
  balance: { fontSize: 40, fontWeight: '800', color: '#111' },
  modes: { flexDirection: 'row', gap: 12 },
  mode: { flex: 1, borderWidth: 3, borderColor: '#111', borderRadius: 12, paddingVertical: 14, alignItems: 'center' },
  modeOn: { backgroundColor: '#111' },
  modeText: { fontSize: 22, fontWeight: '800', color: '#111' },
  modeTextOn: { color: '#fff' },
  input: { borderWidth: 3, borderColor: '#111', borderRadius: 12, fontSize: 28, paddingHorizontal: 16, paddingVertical: 12, color: '#111' },
  button: { backgroundColor: '#0b57d0', borderRadius: 12, paddingVertical: 18, alignItems: 'center' },
  buttonText: { fontSize: 22, fontWeight: '800', color: '#fff' },
  quiet: { backgroundColor: '#eee' },
  quietText: { color: '#111' },
  disabled: { opacity: 0.4 },
});
