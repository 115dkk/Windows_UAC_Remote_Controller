// SPDX-License-Identifier: GPL-2.0-or-later
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./windows-uac-parked-verdict.ps1', import.meta.url));
const quote = (value) => `'${value.replaceAll("'", "''")}'`;

function verdict(path) {
  const result = spawnSync('pwsh', ['-NoLogo', '-NoProfile', '-Command', `& ${quote(script)} -EvidencePath ${quote(path)}`], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout.trim().split(/\r?\n/u);
}

const failedRequest = ['user=X\\uaclabparked session=2', 'window=0x1 foreground_is_window=False', 'request failed: code=1223'];
const keep = {
  name: 'keep', consent: true, parked_seen: true, parked_at_end: true, secure_seen: false,
  journal: ['parked_on_taskbar'], diagnostics: [], request: failedRequest,
};
const unfold = {
  name: 'unfold', consent: true, parked_seen: true, parked_at_end: false, secure_seen: true,
  journal: ['observed', 'notification_sent', 'cancelled'], diagnostics: ['parked_unfolded:1'], request: failedRequest,
};

function check(rounds, expected) {
  const directory = mkdtempSync(join(tmpdir(), 'uac-parked-verdict-'));
  const path = join(directory, 'parked-unfold.json');
  try {
    writeFileSync(path, JSON.stringify({ rounds }));
    assert.deepEqual(verdict(path), expected);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

const pass = ['parked_reproduced=true', 'parked_unfold_verified=true'];
const reproducedOnly = ['parked_reproduced=true', 'parked_unfold_verified=false'];
const nothing = ['parked_reproduced=false', 'parked_unfold_verified=false'];

test('the parked verdict needs a real park under keep and an unfold under deny', () => {
  check([keep, unfold], pass);
});

test('a prompt that never parked under keep proves nothing about unfolding', () => {
  check([{ ...keep, parked_seen: false, parked_at_end: false, journal: ['observed'] }, unfold], nothing);
  check([{ ...keep, parked_at_end: false }, unfold], nothing);
  check([{ ...keep, journal: [] }, unfold], nothing);
  check([{ ...keep, diagnostics: ['parked_unfolded:1'] }, unfold], nothing);
  check([unfold], nothing);
});

test('the unfold round needs the diagnostics row, the secure desktop, the watcher and no notice', () => {
  check([keep, { ...unfold, diagnostics: [] }], reproducedOnly);
  check([keep, { ...unfold, secure_seen: false }], reproducedOnly);
  check([keep, { ...unfold, journal: ['cancelled'] }], reproducedOnly);
  check([keep, { ...unfold, journal: ['parked_on_taskbar', 'observed'] }], reproducedOnly);
  check([keep, { ...unfold, parked_at_end: true }], reproducedOnly);
  check([keep, { ...unfold, diagnostics: ['parked_unfold_failed:post_failed'] }], reproducedOnly);
});

test('an elevated or unfinished request fails either round', () => {
  check([keep, { ...unfold, request: [...failedRequest, 'started elevated child pid=7'] }], reproducedOnly);
  check([{ ...keep, request: ['no log'] }, unfold], nothing);
});

test('missing evidence is not a pass', () => {
  assert.deepEqual(verdict(join(tmpdir(), 'uac-parked-verdict-absent.json')), nothing);
});
