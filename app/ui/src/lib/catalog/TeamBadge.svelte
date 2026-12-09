<script lang="ts">
  // The "Team" badge (spec 6): on a team catalog's root folder and on each of its connections, in the menu and in the
  // Connections window. The catalog's name is its tooltip. The managed folder's rows and root folder say "Managed"
  // ("Managed by your organisation" as the tooltip).
  import { badgeLabel, badgeTitle } from './status';

  let { name = null, managed = false }: { name?: string | null; managed?: boolean } = $props();
</script>

<span class="team-badge" title={badgeTitle(name, managed)}>{badgeLabel(managed)}</span>

<style>
  .team-badge {
    flex: none;
    display: inline-flex;
    align-items: center;
    padding: 0 6px;
    border-radius: var(--radius-pill);
    background: var(--accent-soft);
    color: var(--accent-text);
    font-size: var(--text-xs);
    font-weight: 600;
    line-height: 16px;
    letter-spacing: 0.01em;
    white-space: nowrap;
  }
</style>
