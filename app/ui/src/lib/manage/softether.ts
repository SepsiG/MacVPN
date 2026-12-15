// The SoftEther wizard's logic without Svelte (spec 2026-12-15-softether-wizard-design.md): the form model, the
// field rules (the same as core `softether::SoftEtherInput::validate`, so most mistakes show before the backend is
// asked; the backend checks again and its field errors map back with `fieldErrorsOf`), the approval text, and when
// the New menu offers the wizard (OpenVPN connections can be added).
import type { CertApprovalView, Choice, Kind, SoftEtherError, SoftEtherFieldName, SoftEtherInput } from '../api';
import { caDate, type Tr } from './ras.ts';

/// SoftEther's default listener port.
export const DEFAULT_PORT = 5555;
/// The longest name, HUB and user name (characters).
const MAX_TEXT_CHARS = 255;
/// The longest password and `user@HUB` (UTF-8 bytes): one OpenVPN management value (core `management::MAX_VALUE_BYTES`).
const MAX_VALUE_BYTES = 255;
const MAX_HOST_BYTES = 253;

/// The form as typed (the port as text).
export interface SoftEtherForm {
  name: string;
  host: string;
  port: string;
  hub: string;
  user: string;
  password: string;
}

/// The text under each field that is not right.
export type FieldErrors = Partial<Record<SoftEtherFieldName, string>>;

/// A new wizard's form: everything empty, the port 5555.
export function emptyForm(): SoftEtherForm {
  return { name: '', host: '', port: String(DEFAULT_PORT), hub: '', user: '', password: '' };
}

const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DIGITS = /^\d+$/;
/// A label `inet_aton` reads as a number: decimal, or `0x` and hex digits.
const NUMBER = /^(\d+|0[xX][0-9A-Fa-f]*)$/;
/// C0 and C1 control characters and U+2028 / U+2029 (core `mfa::has_control`, what the management interface refuses).
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

/// Unicode White_Space (Rust `char::is_whitespace`; JS `\s` adds U+FEFF, which Rust does not count).
const WHITE_SPACE = /\p{White_Space}/u;
const EDGE_WHITE_SPACE = /^\p{White_Space}+|\p{White_Space}+$/gu;

const chars = (text: string) => [...text].length;
const bytes = (text: string) => new TextEncoder().encode(text).length;
/// Rust `str::trim`: Unicode White_Space dropped at both ends (JS `trim()` also drops U+FEFF).
const trimmed = (text: string) => text.replace(EDGE_WHITE_SPACE, '');

/// A DNS name in ASCII (`xn--` for international names) or an IPv4 / IPv6 literal; no scheme, port, path,
/// brackets, zone or spaces; not a name of only decimal / `0x` hex labels (core `softether::valid_host`).
export function validHost(host: string): boolean {
  if (host.length === 0 || bytes(host) > MAX_HOST_BYTES) return false;
  if (IPV4.test(host)) return true;
  if (host.includes(':')) return validIpv6(host);
  const labels = host.split('.');
  if (labels.every((l) => NUMBER.test(l))) return false;
  return labels.every((l) => LABEL.test(l));
}

function validIpv6(host: string): boolean {
  if (!/^[0-9A-Fa-f:.]+$/.test(host)) return false;
  try {
    new URL(`https://[${host}]/`);
    return true;
  } catch {
    return false;
  }
}

/// The fields that are not right, with the backend's texts (empty: the form can go to the backend).
export function validateForm(form: SoftEtherForm, tr: Tr): FieldErrors {
  const errors: FieldErrors = {};
  const name = trimmed(form.name);
  if (chars(name) > MAX_TEXT_CHARS || CONTROL.test(name)) errors.name = tr('The name is too long or contains a control character.');
  if (!validHost(trimmed(form.host))) errors.host = tr('Enter the host name or IP address of the server (no https://, path or spaces).');
  const port = DIGITS.test(form.port) ? Number(form.port) : NaN;
  if (!(port >= 1 && port <= 65535)) errors.port = tr('The port must be a number from 1 to 65535.');
  const hub = form.hub;
  const hubOk = !(hub === '' || chars(hub) > MAX_TEXT_CHARS || hub.includes('@') || WHITE_SPACE.test(hub) || CONTROL.test(hub));
  if (!hubOk) errors.hub = tr('Enter the HUB name: no @ and no spaces, at most 255 characters.');
  const user = form.user;
  if (user === '' || chars(user) > MAX_TEXT_CHARS || user.includes('@') || trimmed(user) !== user || CONTROL.test(user)) {
    errors.user = tr('Enter the user name without @HUB and without spaces at the start or end.');
  } else if (hubOk && bytes(`${user}@${hub}`) > MAX_VALUE_BYTES) {
    errors.user = tr('The user name and the HUB name together are too long (user@HUB: at most 255 bytes).');
  }
  if (bytes(form.password) > MAX_VALUE_BYTES || CONTROL.test(form.password)) {
    errors.password = tr('The password is too long or contains a control character.');
  }
  return errors;
}

/// The form as the backend takes it.
export function toInput(form: SoftEtherForm): SoftEtherInput {
  return { name: form.name, host: form.host, port: Number(form.port), hub: form.hub, user: form.user, password: form.password };
}

/// The backend's field errors as the form shows them.
export function fieldErrorsOf(fields: { field: SoftEtherFieldName; message: string }[]): FieldErrors {
  const errors: FieldErrors = {};
  for (const f of fields) errors[f.field] = f.message;
  return errors;
}

/// A rejected wizard call as a `SoftEtherError`: a plain string (e.g. a refused command) or a malformed value (no
/// field list, no view object, no message text) becomes a message.
export function wizardError(e: unknown): SoftEtherError {
  if (typeof e === 'object' && e !== null) {
    const r = e as { type?: unknown; fields?: unknown; view?: unknown; message?: unknown };
    if (r.type === 'invalid' && Array.isArray(r.fields)) return e as SoftEtherError;
    if (r.type === 'changed' && typeof r.view === 'object' && r.view !== null) return e as SoftEtherError;
    if (r.type === 'message' && typeof r.message === 'string') return e as SoftEtherError;
  }
  return { type: 'message', message: String(e) };
}

/// The approval's text: subject, issuer, validity (dates of the UI language) and the SHA-256 fingerprint.
export function approvalMessage(view: CertApprovalView, language: string, tr: Tr): string {
  return [
    tr('Subject: %@', view.subject),
    tr('Issuer: %@', view.issuer),
    tr('Valid from %@ to %@', caDate(view.notBefore, language), caDate(view.notAfter, language)),
    tr('SHA-256 fingerprint: %@', view.sha256),
  ].join('\n');
}

/// The New menu offers **SoftEther…** while OpenVPN connections can be added (the kind gate lets OpenVPN through).
export function softEtherOffered(kinds: Choice<Kind>[]): boolean {
  return kinds.some((k) => k.value === 'openvpn');
}

/// A series of requests of which only the newest counts: an answer to a replaced or dropped one is ignored.
export interface Latest {
  /// A new request; the previous one is no longer current. Returns its ticket.
  start(): number;
  /// The request with this ticket is still the newest and was not dropped.
  isCurrent(ticket: number): boolean;
  /// The running request is dropped (cancelled): its answer is ignored.
  drop(): void;
}

/// A new series (the wizard's certificate read and save; **Cancel** drops the running one).
export function latest(): Latest {
  let current = 0;
  return {
    start: () => ++current,
    isCurrent: (ticket) => ticket === current,
    drop: () => {
      current += 1;
    },
  };
}
