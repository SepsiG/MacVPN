// node --test: the "Managed configs" section's rules (managed.ts): when it is shown, the status rows, the state
// texts and the problem lines; the "Managed" badge and folder rules (catalog/status.ts); and the section's view
// rendered through Svelte's server renderer (as in catalog/views.test.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks, stripTypeScriptTypes } from 'node:module';
import { fileURLToPath } from 'node:url';
import { compile, compileModule } from 'svelte/compiler';
import { render } from 'svelte/server';
import type { Component } from 'svelte';
import type { ManagedView } from '../catalog/catalogApi';

registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith('.') && !/\.(ts|js|json)$/.test(specifier)) {
      for (const candidate of [specifier, `${specifier}.ts`]) {
        try {
          return next(candidate, context);
        } catch {
          // The next candidate.
        }
      }
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    if (url.endsWith('.svelte')) {
      const file = fileURLToPath(url);
      const { js } = compile(readFileSync(file, 'utf8'), { filename: file, generate: 'server', css: 'injected' });
      return { format: 'module', source: js.code, shortCircuit: true };
    }
    if (url.endsWith('.svelte.ts')) {
      const file = fileURLToPath(url);
      const { js } = compileModule(stripTypeScriptTypes(readFileSync(file, 'utf8')), { filename: file, generate: 'server' });
      return { format: 'module', source: js.code, shortCircuit: true };
    }
    if (url.endsWith('.json')) {
      return { format: 'module', source: `export default ${readFileSync(fileURLToPath(url), 'utf8')};`, shortCircuit: true };
    }
    return next(url, context);
  },
});

const { managedMode, managedRows, managedState, problemLines, syncTime } = await import('./managed.ts');
const { MANAGED_CATALOG_ID, badgeLabel, badgeTitle, isManagedFolder, removalText, outdatedText } = await import('../catalog/status.ts');

async function html(path: string, props: Record<string, unknown>): Promise<string> {
  const { default: view } = (await import(path)) as { default: Component<Record<string, unknown>> };
  return render(view, { props }).body;
}

const noop = () => {};

const present: ManagedView = {
  folder: '/Library/Application Support/MacVPN/Managed',
  userFolder: '/Library/Application Support/MacVPN/Managed/anna',
  state: 'present',
  lastSync: '2026-12-09T10:00:00Z',
  problems: [{ file: 'Broken.ovpn', reason: 'forbidden directive' }],
  connections: 2,
};

test('the section: hidden without a managed folder, one line when there is nothing, else the details', () => {
  assert.equal(managedMode(null), 'hidden');
  assert.equal(managedMode({ ...present, state: 'absent', connections: 0, problems: [] }), 'none');
  assert.equal(managedMode({ ...present, state: 'absent', connections: 1 }), 'full', 'connections waiting to disconnect');
  assert.equal(managedMode({ ...present, state: 'present', connections: 0, problems: [] }), 'full');
  assert.equal(managedMode({ ...present, state: 'untrusted', connections: 0 }), 'full');
  assert.equal(managedMode({ ...present, state: 'unreadable', connections: 0 }), 'full');
});

test('the state texts and their severity', () => {
  assert.deepEqual(managedState('absent'), { text: 'Not present', severity: 'muted' });
  assert.deepEqual(managedState('untrusted'), { text: 'Ignored: unsafe permissions', severity: 'error' });
  assert.deepEqual(managedState('unreadable'), { text: 'Cannot be read', severity: 'warn' });
  assert.deepEqual(managedState('present'), { text: 'In use', severity: 'ok' });
  assert.deepEqual(managedState('newer'), { text: 'Not present', severity: 'muted' }, 'an unknown state (a newer backend)');
});

test('the view as rows: the folders, the state, the last sync and the connections', () => {
  const rows = managedRows(present, 'en');
  assert.deepEqual(
    rows.map((r) => [r.label, r.value]),
    [
      ['Folder', present.folder],
      ['Your folder', present.userFolder],
      ['Status', 'In use'],
      ['Last sync', syncTime(present.lastSync, 'en')],
      ['Connections', '2 connections'],
    ],
  );
  assert.equal(rows[2].severity, 'ok');
  assert.equal(managedRows({ ...present, lastSync: null, connections: 1 }, 'en')[3].value, 'Never');
  assert.equal(managedRows({ ...present, connections: 1 }, 'en')[4].value, '1 connection');
});

test('the last sync time in the window language', () => {
  assert.equal(syncTime(null, 'en'), 'Never');
  const at = '2026-12-09T10:00:00Z';
  const en = new Date(at).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
  assert.equal(syncTime(at, 'en'), en);
  assert.equal(syncTime(at, 'hu'), new Date(at).toLocaleString('hu-HU', { dateStyle: 'medium', timeStyle: 'short' }));
  assert.equal(syncTime('not a date', 'en'), 'not a date', 'shown as is rather than "Invalid Date"');
});

test('the problems as "file: reason"', () => {
  assert.deepEqual(problemLines(present), ['Broken.ovpn: forbidden directive']);
  assert.deepEqual(problemLines({ ...present, problems: [] }), []);
});

test('the managed badge says Managed, not Team; the team badge is unchanged', () => {
  assert.equal(badgeLabel(true), 'Managed');
  assert.equal(badgeLabel(false), 'Team');
  assert.equal(badgeLabel(undefined), 'Team');
  assert.equal(badgeTitle('Managed', true), 'Managed by your organisation');
  assert.equal(badgeTitle('Acme VPN', false), 'Managed by the team catalog “Acme VPN”');
  assert.equal(badgeTitle(null, false), undefined);
  assert.equal(removalText(true), 'Removed from the managed folder — disappears after you disconnect');
  assert.equal(removalText(false), 'Removed from the team catalog — disappears after you disconnect');
  assert.equal(outdatedText(true), 'The managed folder changed this connection: reinstall its profile');
  assert.equal(outdatedText(false), 'The team catalog changed this connection: reinstall its profile');
});

test('the managed root folder is recognised by the managed catalog id', () => {
  const folders = { m: MANAGED_CATALOG_ID, t: '38B51E6D-5D77-4ABE-BFDF-B0E5DE45B1C4' };
  assert.ok(isManagedFolder(folders, 'm'));
  assert.ok(!isManagedFolder(folders, 't'));
  assert.ok(!isManagedFolder(folders, 'mine'));
  assert.ok(!isManagedFolder(undefined, 'm'));
  assert.ok(!isManagedFolder(folders, null));
});

test('the section view: nothing, one muted line, or the details with "Sync now"', async () => {
  const props = { language: 'en', syncing: false, error: null, onsync: noop };
  assert.equal((await html('./ManagedSectionView.svelte', { ...props, view: null })).replace(/<!--.*?-->/g, '').trim(), '');
  const none = await html('./ManagedSectionView.svelte', { ...props, view: { ...present, state: 'absent', connections: 0, problems: [] } });
  assert.match(none, /class="none[^"]*"[^>]*>No managed folder on this computer</);
  assert.doesNotMatch(none, /Sync now|Your folder/);
  const full = await html('./ManagedSectionView.svelte', { ...props, view: present });
  assert.match(full, /Managed configs/);
  for (const text of [present.folder, present.userFolder, 'In use', 'Broken.ovpn: forbidden directive', '2 connections']) {
    assert.ok(full.includes(text), text);
  }
  assert.match(full, /<button[^>]*class="sync[^"]*"[^>]*>.*Sync now/s);
  assert.doesNotMatch(full, /No managed folder on this computer/);
  const busy = await html('./ManagedSectionView.svelte', { ...props, view: present, syncing: true, error: 'The vault is locked.' });
  assert.match(busy, /<button[^>]*disabled[^>]*>.*Syncing…/s);
  assert.match(busy, /role="alert"[^>]*>.*The vault is locked\./s);
});

test('the managed badge and folder in the menu, the tree and the detail', async () => {
  const folder = {
    type: 'folder', id: 'm', name: 'Managed', parent: null, depth: 0, color: null, colorSource: 'none', ownColor: null, collapsed: false,
    activeCount: 0, hasConnected: false, connectionCount: 1, itemCount: 1, folderCount: 0,
  };
  const row = await html('../folders/FolderRow.svelte', { folder, collapsed: false, team: true, managed: true, ontoggle: noop });
  assert.match(row, /title="Managed by your organisation"[^>]*>Managed</);
  assert.doesNotMatch(row, />Team</);
  const badge = { catalogId: MANAGED_CATALOG_ID, name: 'Managed', pendingRemoval: true, profileOutdated: true, managed: true };
  const bar = await html('../catalog/TeamConnectionBar.svelte', { id: 'r', name: 'Office', badge, native: true });
  assert.match(bar, /title="Managed by your organisation"[^>]*>Managed</);
  assert.match(bar, /class="managed[^"]*">Managed by your organisation</);
  assert.match(bar, /Removed from the managed folder — disappears after you disconnect/);
  assert.match(bar, /The managed folder changed this connection: reinstall its profile/);
  assert.doesNotMatch(bar, /team catalog|>Team</);
});
