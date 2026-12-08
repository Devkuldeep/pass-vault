// Shared setup for the browser checks: an app server on a random port and a scratch folder.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createVaultServer } from '../../server.mjs';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function startEnvironment() {
  const scratch = mkdtempSync(path.join(os.tmpdir(), 'pass-vault-e2e-'));
  // Set E2E_SHOTS to a folder to keep the screenshots after the run.
  const shots = process.env.E2E_SHOTS ? path.resolve(process.env.E2E_SHOTS) : path.join(scratch, 'shots');
  const downloads = path.join(scratch, 'downloads');
  mkdirSync(shots, { recursive: true });
  mkdirSync(downloads, { recursive: true });
  const notABackup = path.join(scratch, 'not-a-backup.json');
  writeFileSync(notABackup, '{"hello":"world"}\n');

  // The sync file stays inside the scratch folder, never in the real home directory.
  const syncFile = path.join(scratch, 'sync', 'vault.json');
  const server = createVaultServer({ syncFile });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;

  return {
    scratch, shots, downloads, notABackup, origin, syncFile,
    async stop() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      rmSync(scratch, { recursive: true, force: true });
    },
  };
}

/** Tiny assertion collector so one failure does not hide the rest. */
export function createChecker() {
  let passed = 0;
  const failures = [];
  return {
    failures,
    check(name, condition, detail = '') {
      if (condition) {
        passed++;
        console.log('  ok  ' + name);
      } else {
        failures.push(name);
        console.log('  FAIL ' + name + (detail ? ' :: ' + detail : ''));
      }
    },
    finish() {
      console.log(`\n${passed} passed, ${failures.length} failed`);
      for (const failure of failures) console.log('  - ' + failure);
      return failures.length ? 1 : 0;
    },
  };
}
