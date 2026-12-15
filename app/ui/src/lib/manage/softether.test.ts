// node --test: the SoftEther wizard's form rules (the same as core `softether::SoftEtherInput::validate`), the
// backend-error mapping, the approval text and when the New menu offers the wizard.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import type { Choice, Kind } from '../api';
import {
  approvalMessage,
  emptyForm,
  fieldErrorsOf,
  latest,
  softEtherOffered,
  toInput,
  validHost,
  validateForm,
  wizardError,
  type SoftEtherForm,
} from './softether.ts';

const tr = (key: string, ...args: (string | number)[]) => (args.length ? `<${key}|${args.join('|')}>` : `<${key}>`);
const good: SoftEtherForm = { name: 'Office', host: 'vpn.example.com', port: '5555', hub: 'SALES', user: 'alice', password: 'pw' };

test('hosts follow the backend rule', () => {
  const longest = Array(127).fill('a').join('.');
  for (const h of ['vpn.example.com', 'VPN.Example.COM', 'localhost', 'a-b.example', 'xn--bcher-kva.example', '192.0.2.10', '2001:db8::1', '::1', longest]) {
    assert.ok(validHost(h), h);
  }
  for (const h of [
    '',
    'https://vpn.example.com',
    'vpn.example.com/path',
    'vpn example.com',
    ' vpn.example.com',
    'vpn.example.com:5555',
    '-vpn.example.com',
    'vpn-.example.com',
    'vpn..example.com',
    'vpn.example.com.',
    'user@vpn.example.com',
    '1.2.3',
    '192.0.2.256',
    '[2001:db8::1]',
    'fe80::1%en0',
    'bücher.example',
    Array(128).fill('a').join('.'),
    'a'.repeat(64),
    '0x7f.0.0.1',
    '0x7F000001',
    '127.1',
  ]) {
    assert.ok(!validHost(h), h);
  }
  for (const h of ['0xcafe.example.com', 'vpn.0xc0.example.com', '0x.example.com', `${'a'.repeat(63)}.example.com`]) {
    assert.ok(validHost(h), h);
  }
});

test('IPv6 literals follow Rust `Ipv6Addr::from_str`', () => {
  // Each case checked against Rust's parser: embedded IPv4 only at the end and without leading zeros, at most 8 groups.
  for (const h of ['::1.2.3.4', '1::2:3:4:5:6:7', '::1:2:3:4:5:6:7', '1:2:3:4:5:6:7::', '1:2:3:4:5:6:1.2.3.4', '::ffff:255.255.255.255', '2001:DB8::A']) {
    assert.ok(validHost(h), h);
  }
  for (const h of [
    '::ffff:01.2.3.4',
    '::ffff:1.2.3.04',
    ':::',
    '1:2:3:4:5:6:7:8:9',
    '1:2:3:4:5:6:7:1.2.3.4',
    '1:2:3:4:5:6::1.2.3.4',
    '1:2:3:4:5:6:7::8',
    '::1.2.3',
    '::1.2.3.4.5',
    '::256.1.1.1',
    '1.2.3.4::',
    '::00001',
    ':1::2',
    '1::2:',
    '::ffff:0x1.2.3.4',
  ]) {
    assert.ok(!validHost(h), h);
  }
});

test('a good form has no errors and becomes the backend input', () => {
  assert.deepEqual(validateForm(good, tr), {});
  assert.deepEqual(toInput(good), { name: 'Office', host: 'vpn.example.com', port: 5555, hub: 'SALES', user: 'alice', password: 'pw' });
  assert.deepEqual(emptyForm(), { name: '', host: '', port: '5555', hub: '', user: '', password: '' });
  assert.deepEqual(validateForm({ ...good, name: '', password: '', user: 'Alice Smith', hub: 'Értékesítés' }, tr), {});
});

test('every field is checked with the backend texts', () => {
  const errors = validateForm(
    { name: 'x'.repeat(256), host: 'https://vpn.example.com', port: '70000', hub: 'SA LES', user: 'alice@SALES', password: 'p'.repeat(256) },
    tr,
  );
  assert.deepEqual(errors, {
    name: '<The name is too long or contains a control character.>',
    host: '<Enter the host name or IP address of the server (no https://, path or spaces).>',
    port: '<The port must be a number from 1 to 65535.>',
    hub: '<Enter the HUB name: no @ and no spaces, at most 255 characters.>',
    user: '<Enter the user name without @HUB and without spaces at the start or end.>',
    password: '<The password is too long or contains a control character.>',
  });
  assert.deepEqual(validateForm({ ...good, host: ' vpn.example.com ' }, tr), {});
  for (const password of ['p'.repeat(255), `${'é'.repeat(127)}a`]) assert.equal(validateForm({ ...good, password }, tr).password, undefined);
  for (const password of ['p'.repeat(256), `${'é'.repeat(127)}aa`, 'pass\nword', 'pw\u2028']) {
    assert.ok(validateForm({ ...good, password }, tr).password, JSON.stringify(password));
  }
  assert.deepEqual(validateForm({ ...good, user: 'u'.repeat(127), hub: 'h'.repeat(127) }, tr), {});
  assert.deepEqual(validateForm({ ...good, user: 'u'.repeat(128), hub: 'h'.repeat(127) }, tr), {
    user: '<The user name and the HUB name together are too long (user@HUB: at most 255 bytes).>',
  });
  for (const port of ['0', '', '1.5', '-1', ' 5555', '65536']) assert.ok(validateForm({ ...good, port }, tr).port, port);
  for (const port of ['1', '443', '65535']) assert.equal(validateForm({ ...good, port }, tr).port, undefined, port);
  for (const user of ['', ' alice', 'alice ', 'a\u0001']) assert.ok(validateForm({ ...good, user }, tr).user, JSON.stringify(user));
  for (const hub of ['', 'SALES@x', '\tSALES', 'h'.repeat(256)]) assert.ok(validateForm({ ...good, hub }, tr).hub, hub);
});

test('backend errors map to the form', () => {
  assert.deepEqual(fieldErrorsOf([{ field: 'hub', message: 'm' }, { field: 'port', message: 'p' }]), { hub: 'm', port: 'p' });
  const view = { subject: 's', issuer: 'i', notBefore: 0, notAfter: 1, sha256: 'AA', warnings: [] };
  assert.deepEqual(wizardError({ type: 'changed', view, message: 'c' }), { type: 'changed', view, message: 'c' });
  assert.deepEqual(wizardError({ type: 'invalid', fields: [] }), { type: 'invalid', fields: [] });
  assert.deepEqual(wizardError('refused by the window guard'), { type: 'message', message: 'refused by the window guard' });
  assert.deepEqual(wizardError({ type: 'other' }), { type: 'message', message: '[object Object]' });
  // A malformed rejection is never taken for a field list or an approval view.
  for (const malformed of [
    { type: 'invalid' },
    { type: 'invalid', fields: 'host' },
    { type: 'changed', message: 'c' },
    { type: 'changed', view: null, message: 'c' },
    { type: 'changed', view: 'v', message: 'c' },
    { type: 'message', message: 5 },
  ]) {
    assert.deepEqual(wizardError(malformed), { type: 'message', message: '[object Object]' }, JSON.stringify(malformed));
  }
  assert.deepEqual(wizardError({ type: 'message', message: 'm' }), { type: 'message', message: 'm' });
});

test('the approval text lists subject, issuer, validity and fingerprint', () => {
  const view = { subject: 'CN=vpn.example.com', issuer: 'CN=vpn.example.com', notBefore: 1700000000, notAfter: 2000000000, sha256: 'AB:CD', warnings: ['w'] };
  assert.equal(
    approvalMessage(view, 'en', tr),
    [
      '<Subject: %@|CN=vpn.example.com>',
      '<Issuer: %@|CN=vpn.example.com>',
      '<Valid from %@ to %@|Nov 14, 2023|May 18, 2033>',
      '<SHA-256 fingerprint: %@|AB:CD>',
    ].join('\n'),
  );
});

test('the New menu offers the wizard only while OpenVPN connections can be added', () => {
  const kinds = (values: Kind[]): Choice<Kind>[] => values.map((value) => ({ value, title: value }));
  assert.ok(softEtherOffered(kinds(['openvpn', 'wireguard'])));
  assert.ok(!softEtherOffered(kinds(['wireguard', 'sstp'])));
  assert.ok(!softEtherOffered([]));
});

test('white space and the length are counted as the backend does', () => {
  // Rust `str::trim` / `char::is_whitespace` (Unicode White_Space): U+FEFF is not white space, U+00A0 is.
  assert.equal(validateForm({ ...good, host: '\ufeffvpn.example.com' }, tr).host !== undefined, true);
  assert.deepEqual(validateForm({ ...good, host: '\u00a0vpn.example.com\u3000', name: '\u2003Office ' }, tr), {});
  assert.deepEqual(validateForm({ ...good, user: 'alice\ufeff', hub: 'SA\ufeffLES' }, tr), {});
  for (const user of ['\u00a0alice', 'alice\u3000']) assert.ok(validateForm({ ...good, user }, tr).user, JSON.stringify(user));
  for (const hub of ['SA\u00a0LES', 'SA\u2003LES']) assert.ok(validateForm({ ...good, hub }, tr).hub, JSON.stringify(hub));
  // The name's limit is in characters (code points), the host's in bytes.
  assert.deepEqual(validateForm({ ...good, name: '😀'.repeat(255) }, tr), {});
  assert.ok(validateForm({ ...good, name: '😀'.repeat(256) }, tr).name);
  assert.ok(!validHost(`${'é'.repeat(200)}`));
});

const source = (name: string) => readFileSync(new URL(`./${name}`, import.meta.url), 'utf8');

test('the Sidebar offers SoftEther… after the kinds, the window hosts the wizard', () => {
  const sidebar = source('Sidebar.svelte');
  const kindsLoop = sidebar.indexOf('{#each kinds as kind (kind.value)}');
  const entry = sidebar.indexOf("{tr('SoftEther…')}");
  assert.ok(kindsLoop > 0 && entry > kindsLoop, 'listed after the kinds');
  assert.ok(entry < sidebar.indexOf("{tr('Import from File…')}"));
  assert.ok(sidebar.includes('{#if softEtherOffered(kinds)}'));
  assert.ok(sidebar.includes('onsoftether();'));
  const manage = source('Manage.svelte');
  assert.ok(manage.includes('onsoftether={() => (softEther = true)}'));
  // The window's own alerts (unsaved changes, questions, notices, reports) stack on top of the wizard, which stays
  // mounted under them (the form survives) but leaves Escape to them.
  const wizardAt = manage.indexOf('<SoftEtherWizard');
  assert.ok(wizardAt > 0 && wizardAt < manage.indexOf('{#if vm?.manage.pending}'), 'the wizard comes before the alerts');
  assert.ok(manage.includes('<SoftEtherWizard {covered} onclose={() => (softEther = false)} />'));
  assert.ok(manage.includes('const covered = $derived(!!(vm?.manage.pending || vm?.manage.question || notice || report));'));
});

test('a covered Modal ignores Escape and every Modal has its own title id', () => {
  const modal = source('Modal.svelte');
  assert.ok(modal.includes('active = true'));
  assert.ok(/function keydown\(event: KeyboardEvent\) \{\s*if \(!active\) return;/.test(modal));
  assert.ok(!modal.includes('id="modal-title"'), 'no fixed id');
  assert.ok(modal.includes('const uid = $props.id();') && modal.includes('const titleId = `modal-title-${uid}`;'));
  assert.ok(modal.includes('aria-labelledby={titleId}') && modal.includes('id={titleId}'));
  const wizard = source('SoftEtherWizard.svelte');
  assert.ok(wizard.includes('active={!covered}'));
});

test('the wizard keeps the user informed and the focus where the work is', () => {
  const wizard = source('SoftEtherWizard.svelte');
  const approval = wizard.slice(wizard.indexOf('{#if view}'), wizard.indexOf('{:else}', wizard.indexOf('{#if view}')));
  assert.ok(approval.includes(`{#if busy}<p class="note" role="status">{tr('Checking the certificate and saving…')}</p>{/if}`));
  assert.ok(wizard.includes('bind:this={nameInput}'));
  assert.ok(wizard.includes('[aria-invalid="true"]'));
  assert.ok(wizard.includes('modal?.focusPrimary()'));
  assert.ok(source('Modal.svelte').includes('export function focusPrimary()'));
});

test('latest(): only the newest request is current; a dropped one never is', () => {
  const requests = latest();
  const first = requests.start();
  assert.ok(requests.isCurrent(first));
  const second = requests.start();
  assert.ok(!requests.isCurrent(first), 'a replaced request is stale');
  assert.ok(requests.isCurrent(second));
  requests.drop();
  assert.ok(!requests.isCurrent(second), 'a cancelled request is stale');
  const third = requests.start();
  assert.ok(requests.isCurrent(third) && !requests.isCurrent(second) && !requests.isCurrent(first));
  // Each series counts on its own.
  const other = latest();
  other.start();
  assert.ok(requests.isCurrent(third));
});

test('the wizard asks the backend only through its two calls and shows the backend errors', () => {
  const wizard = source('SoftEtherWizard.svelte');
  for (const call of [
    'api.softetherInspect(toInput(form))',
    'api.softetherCreate(toInput(form), view.sha256)',
    'validateForm(form, tr)',
    'wizardError(e)',
    'fieldErrorsOf(error.fields)',
    'approvalMessage(view, i18n.language, tr)',
  ]) {
    assert.ok(wizard.includes(call), call);
  }
  // An answer to a cancelled or replaced request is dropped.
  assert.ok(wizard.includes('const requests = latest();'));
  assert.ok(wizard.includes('if (requests.isCurrent(mine))'));
  assert.ok(wizard.includes('requests.drop();'));
  assert.ok(wizard.includes('type="password"'));
  // Each field error is tied to its input; nothing of the form reaches the console.
  for (const field of ['name', 'host', 'port', 'hub', 'user', 'password']) {
    assert.ok(wizard.includes(`{@render fieldError('${field}')}`), field);
    assert.ok(wizard.includes(`aria-describedby={describedBy('${field}')}`), field);
  }
  assert.ok(!/console\.(log|info|debug|warn)\(/.test(wizard));
});
