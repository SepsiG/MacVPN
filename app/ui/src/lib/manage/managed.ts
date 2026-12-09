// The "Managed configs" section's rules (spec 6 of the managed folder design), pure so `node --test` checks them:
// when the section is shown, its status rows, the folder state's text and the problem lines.
import type { ManagedView } from '../catalog/catalogApi';
import type { Severity, StatusLine } from '../catalog/status';
import { connectionsText } from '../counts';
import { tr } from '../l10n.svelte';

/// `hidden`: no managed folder on this platform; `none`: no folder and no managed connection (one muted line);
/// `full`: the details and "Sync now".
export type ManagedMode = 'hidden' | 'none' | 'full';

/// One line of the section's facts.
export interface ManagedRow {
  label: string;
  value: string;
  /// The status line's colour (only the state row has one).
  severity?: Severity;
}

export function managedMode(view: ManagedView | null): ManagedMode {
  if (view === null) return 'hidden';
  return view.state === 'absent' && view.connections === 0 ? 'none' : 'full';
}

/// The folder's state as text; an unknown state (a newer backend) reads as absent.
export function managedState(state: string): StatusLine {
  switch (state) {
    case 'present':
      return { text: tr('In use'), severity: 'ok' };
    case 'untrusted':
      return { text: tr('Ignored: unsafe permissions'), severity: 'error' };
    case 'unreadable':
      return { text: tr('Cannot be read'), severity: 'warn' };
    default:
      return { text: tr('Not present'), severity: 'muted' };
  }
}

/// The last sync in the window's language; `null`: "Never". A text that is not a date is shown as it is.
export function syncTime(iso: string | null, language: 'en' | 'hu'): string {
  if (iso === null) return tr('Never');
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(language === 'hu' ? 'hu-HU' : 'en-US', { dateStyle: 'medium', timeStyle: 'short' });
}

/// The section's facts: the folder, the user's own folder, the state, the last sync and the managed connections.
export function managedRows(view: ManagedView, language: 'en' | 'hu'): ManagedRow[] {
  const state = managedState(view.state);
  return [
    { label: tr('Folder'), value: view.folder },
    { label: tr('Your folder'), value: view.userFolder },
    { label: tr('Status'), value: state.text, severity: state.severity },
    { label: tr('Last sync'), value: syncTime(view.lastSync, language) },
    { label: tr('Connections'), value: connectionsText(view.connections) },
  ];
}

/// What the last scan left out, one "file: reason" line each.
export function problemLines(view: ManagedView): string[] {
  return view.problems.map((p) => tr('%@: %@', p.file, p.reason));
}
