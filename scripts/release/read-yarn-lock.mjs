// Use Yarn's real lock parser: quoting, indentation and YAML structure are data.
import fs from 'node:fs';
import { parseSyml } from '@yarnpkg/parsers';

const lock = parseSyml(fs.readFileSync(0, 'utf8'));
if (lock === null || typeof lock !== 'object' || Array.isArray(lock)) {
  throw new Error('Invalid Yarn lock structure.');
}
const resolutions = [];
for (const [selector, entry] of Object.entries(lock)) {
  if (selector === '__metadata') continue;
  if (entry === null || typeof entry !== 'object' || Array.isArray(entry)
      || !Object.hasOwn(entry, 'resolution') || typeof entry.resolution !== 'string') {
    throw new Error('A Yarn lock entry lacks an exact resolution.');
  }
  resolutions.push(entry.resolution);
}
process.stdout.write(JSON.stringify(resolutions));
