// SPDX-License-Identifier: GPL-2.0-or-later
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./windows-uac-cancel-verdict.ps1', import.meta.url));
const quote = (value) => `'${value.replaceAll("'", "''")}'`;

function verdict(cancelResult, requestLog, nextObserved) {
  const command = [
    '&', quote(script),
    '-CancelResult', `@(${cancelResult.map(quote).join(',')})`,
    '-RequestLogPath', quote(requestLog),
    ...(nextObserved ? ['-NextRequestObserved'] : []),
  ].join(' ');
  const result = spawnSync('pwsh', ['-NoLogo', '-NoProfile', '-Command', command], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout.trim();
}

test('the lab cancel verdict needs the given exit code, a failed request and the next prompt', () => {
  const directory = mkdtempSync(join(tmpdir(), 'uac-cancel-verdict-'));
  const log = join(directory, 'request.log');
  try {
    writeFileSync(log, 'user=uaclabuser elevated=False session=1\nrequest failed: code=1223 The operation was canceled by the user.\n');
    assert.equal(verdict(['pid=42 exited:1223'], log, true), 'cancel_verified=true');
    assert.equal(verdict(['pid=42 exited:1223'], log, false), 'cancel_verified=false');
    assert.equal(verdict(['pid=42 exited:0'], log, true), 'cancel_verified=false');
    assert.equal(verdict(['pid=42 still_running'], log, true), 'cancel_verified=false');
    assert.equal(verdict(['none'], log, true), 'cancel_verified=false');
    assert.equal(verdict(['pid=42 exited:1223', 'pid=43 exited:1223'], log, true), 'cancel_verified=false');
    assert.equal(verdict(['pid=42 exited:1223'], join(directory, 'missing.log'), true), 'cancel_verified=false');

    writeFileSync(log, 'request failed: code=1223 x\nstarted elevated child pid=7\n');
    assert.equal(verdict(['pid=42 exited:1223'], log, true), 'cancel_verified=false');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
