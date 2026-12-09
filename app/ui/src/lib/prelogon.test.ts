// node --test src/lib/ : WinVPN's pre-logon row (spec 2026-12-09-win-prelogon-design.md 3.4): shown first, apart
// from the folder tree, with a read-only detail.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { navigationItems, prelogonCanDisconnect, prelogonShown, rowsWithPrelogon } from './prelogon.ts';
import type { Row } from './api.ts';

const row = (id: string, extra: Partial<Row> = {}): Row =>
  ({
    id,
    name: id,
    typeLabel: 'OpenVPN',
    managed: true,
    kind: 'openvpn',
    storedSecrets: false,
    pinned: false,
    available: true,
    switchOn: false,
    switchEnabled: true,
    heldBy: [],
    state: 'disconnected',
    ...extra,
  }) as Row;

const source = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
const markup = (text: string) => text.slice(text.indexOf('</script>'), text.indexOf('<style>') >= 0 ? text.indexOf('<style>') : undefined);

test('the pre-logon row is looked up with the others, first', () => {
  const pre = row('P', { prelogon: true, managed: false, typeLabel: 'Pre-logon' });
  assert.deepEqual(rowsWithPrelogon([row('A')], pre).map((r) => r.id), ['P', 'A']);
  assert.deepEqual(rowsWithPrelogon([row('A')], undefined).map((r) => r.id), ['A']);
});

test('the menu shows the pre-logon row above the tree and counts it as content', () => {
  const m = markup(source('./Menu.svelte'));
  const pre = m.indexOf('row={vm.prelogon}');
  const tree = m.indexOf('{#each entries as entry');
  assert.ok(pre > 0 && pre < tree, 'the pre-logon row comes before the tree');
  assert.match(m, /vm && tree\.length === 0 && !vm\.prelogon/);
});

test('the menu switch of the pre-logon row only takes it down, also a failed one', () => {
  const script = source('./Menu.svelte');
  assert.match(script, /if \(row\.prelogon\) \{\s*if \(prelogonCanDisconnect\(row\)\) api\.disconnect\(row\.id\)/);
  assert.doesNotMatch(script, /row\.prelogon && !row\.switchOn/);
});

test('Disconnect acts on an up, coming-up or failed row, never on one going down', () => {
  const pre = (extra: Partial<Row>) => row('P', { prelogon: true, managed: false, ...extra });
  assert.equal(prelogonCanDisconnect(pre({ state: 'connected', switchOn: true } as Partial<Row>)), true);
  assert.equal(prelogonCanDisconnect(pre({ state: 'connecting', switchOn: true } as Partial<Row>)), true);
  // Failed: off, but `down` makes the service forget it (otherwise the row could never go).
  assert.equal(prelogonCanDisconnect(pre({ state: 'failed', reason: 'x', switchOn: false } as Partial<Row>)), true);
  assert.equal(prelogonCanDisconnect(pre({ state: 'disconnecting', switchOn: true, switchEnabled: false } as Partial<Row>)), false);
  const d = source('./manage/PrelogonDetail.svelte');
  assert.match(d, /disabled=\{!prelogonCanDisconnect\(row\)\}/);
});

test('the search finds the pre-logon row by its name and its type label, and Up / Down / Return reach it first', () => {
  const pre = row('P', { name: 'Iroda', prelogon: true, managed: false, typeLabel: 'Bejelentkezés előtti' });
  assert.equal(prelogonShown(pre, ''), true);
  assert.equal(prelogonShown(pre, 'irod'), true);
  assert.equal(prelogonShown(pre, 'bejelentkezes'), true, 'the localized label, without diacritics');
  assert.equal(prelogonShown(pre, 'zzz'), false);
  assert.deepEqual(navigationItems(['A', 'B'], pre), ['P', 'A', 'B']);
  assert.deepEqual(navigationItems(['A'], null), ['A']);
});

test('the sidebar lists it above the folder tree and selects it by id', () => {
  const s = markup(source('./manage/Sidebar.svelte'));
  const pre = s.indexOf('class="row prelogon"');
  assert.ok(pre > 0 && pre < s.indexOf('<FolderTree'));
  assert.match(s, /onclick=\{\(\) => onselect\(prelogon\.id\)\}/);
});

test('the detail branch comes before the managed and system ones, and is read-only', () => {
  const m = markup(source('./manage/Manage.svelte'));
  const pre = m.indexOf('row && row.prelogon');
  assert.ok(pre > 0 && pre < m.indexOf('row && row.managed && row.kind'));
  assert.match(m, /prelogon=\{vm\?\.prelogon \?\? null\}/);
  const d = source('./manage/PrelogonDetail.svelte');
  assert.match(d, /<LogPanel /);
  assert.doesNotMatch(d, /EditorHost|SecretField|CredentialSelector|api\.connect\(/);
  assert.match(d, /api\.disconnect\(row\.id\)/);
});

test('the Connections window finds the selected pre-logon row', () => {
  const script = source('./manage/Manage.svelte');
  assert.match(script, /rowsWithPrelogon\(vm\?\.rows \?\? \[\], vm\?\.prelogon\)/);
});
