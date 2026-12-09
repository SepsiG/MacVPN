// WinVPN's pre-logon connection (started on the Windows sign-in screen, handed to this user at sign-in): a row of
// its own, never in the folder tree, ranking or the editors.
import type { Row } from './api';
import { matches, normalizeQuery, rowTexts } from './manage/search.ts';

/// The rows a selection is looked up in: the pre-logon row first, then the view model's rows.
export function rowsWithPrelogon(rows: Row[], prelogon: Row | undefined): Row[] {
  return prelogon ? [prelogon, ...rows] : rows;
}

/// Its Disconnect (the detail's button, the menu's switch) can act: while it is up or coming up, and once it failed
/// (`down` makes the service forget it, otherwise the row could never go); not while it is going down.
export function prelogonCanDisconnect(row: Row): boolean {
  return (row.switchOn && row.switchEnabled) || row.state === 'failed';
}

/// The Connections window's search shows it: no search, or the query matches its name or its type label (the
/// localized "Pre-logon"), as the tree's rows match.
export function prelogonShown(row: Row, query: string): boolean {
  return normalizeQuery(query) === '' || rowTexts(row).some((text) => matches(text, query));
}

/// What Up / Down / Return move through while searching: the shown pre-logon row first (it is listed above the
/// tree), then the tree's results.
export function navigationItems(items: readonly string[], prelogon: Row | null): string[] {
  return prelogon ? [prelogon.id, ...items] : [...items];
}
