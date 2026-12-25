import fs from 'node:fs';

import { createWalletServer } from './server.mjs';

const port = Number(process.env.PORT ?? 4107);
// A fake PIN for a fake account.
const pin = process.env.WALLET_PIN ?? '493817';
const challengeTtlMs = Number(process.env.CHALLENGE_TTL_MS ?? 60_000);
const eventsFile = process.env.EVENTS_FILE;

const onEvent = (event) => {
  const line = JSON.stringify(event);
  console.log(line);
  if (eventsFile) fs.appendFileSync(eventsFile, line + '\n');
};

createWalletServer({ pin, challengeTtlMs, onEvent }).listen(port, '127.0.0.1', () => {
  console.log(`wallet server on http://127.0.0.1:${port}, demo wallet PIN ${pin}`);
});
