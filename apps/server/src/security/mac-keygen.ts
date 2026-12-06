import fs from 'node:fs';
import { generateMacKeyringConfig } from './mac-keyring';

const [output, keyId = 'mac-2026-01', extra] = process.argv.slice(2);
if (!output || extra !== undefined) throw new Error('Usage: node --import tsx src/security/mac-keygen.ts OUTPUT_FILE [KEY_ID]');
// Exclusive create avoids replacing live material. Private bytes never go to stdout.
fs.writeFileSync(output, `${JSON.stringify(generateMacKeyringConfig(keyId), null, 2)}\n`, { flag: 'wx', mode: 0o600 });
process.stdout.write('Created private MAC keyring file. Keep it outside source control and import it through the secret store.\n');
