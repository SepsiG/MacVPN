<script lang="ts">
  // The "Managed configs" section's view (spec 6 of the managed folder design): nothing without a managed folder on
  // this platform; one muted line while there is no folder and no managed connection; otherwise the folders, the
  // state, the last sync, the managed connections, what the last scan left out ("file: reason") and "Sync now".
  // Only props (`ManagedSection` calls the backend).
  import Icon from '../Icon.svelte';
  import type { ManagedView } from '../catalog/catalogApi';
  import { tr } from '../l10n.svelte';
  import { managedMode, managedRows, problemLines } from './managed';

  let {
    view,
    language,
    syncing = false,
    error = null,
    onsync,
  }: {
    view: ManagedView | null;
    language: 'en' | 'hu';
    syncing?: boolean;
    /// Why the last "Sync now" failed (translated).
    error?: string | null;
    onsync: () => void;
  } = $props();

  const mode = $derived(managedMode(view));
</script>

{#if view && mode === 'none'}
  <p class="none secondary">{tr('No managed folder on this computer')}</p>
{:else if view && mode === 'full'}
  {@const problems = problemLines(view)}
  <section class="card managed-configs">
    <div class="head">
      <h2>{tr('Managed configs')}</h2>
      <span class="spacer"></span>
      <button class="sync" disabled={syncing} onclick={onsync}><Icon name="refresh" />{syncing ? tr('Syncing…') : tr('Sync now')}</button>
    </div>
    {#if error}
      <p class="problem" role="alert"><Icon name="warning" /><span>{error}</span></p>
    {/if}
    <dl class="facts">
      {#each managedRows(view, language) as row (row.label)}
        <dt>{row.label}</dt>
        <dd class={row.severity ?? ''}>{row.value}</dd>
      {/each}
    </dl>
    {#if problems.length > 0}
      <ul class="problems">
        {#each problems as line, i (i)}
          <li><Icon name="warning" /><span>{line}</span></li>
        {/each}
      </ul>
    {/if}
  </section>
{/if}

<style>
  p {
    margin: 0;
  }
  .secondary {
    color: var(--secondary);
    font-size: var(--text-md);
  }
  .card {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: 14px 16px;
    border-radius: var(--radius-card);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    outline: 1px solid var(--border);
    outline-offset: -1px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: var(--space-4);
  }
  .spacer {
    flex: 1;
  }
  h2 {
    font-size: var(--text-md);
    font-weight: 600;
    margin: 0;
  }
  .sync :global(.icon) {
    width: 13px;
    height: 13px;
  }
  .facts {
    display: grid;
    grid-template-columns: minmax(120px, 34%) 1fr;
    gap: 6px var(--space-4);
    margin: 4px 0 0;
    font-size: var(--text-md);
  }
  dt {
    color: var(--secondary);
  }
  dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
    -webkit-user-select: text;
    user-select: text;
  }
  dd.ok {
    color: var(--state-on-text);
  }
  dd.warn {
    color: var(--state-busy-text);
  }
  dd.error {
    color: var(--state-fail-text);
  }
  dd.muted {
    color: var(--secondary);
  }
  .problem,
  .problems li {
    display: flex;
    align-items: flex-start;
    gap: var(--space-3);
    font-size: var(--text-md);
    overflow-wrap: anywhere;
  }
  .problem {
    padding: 8px 10px;
    border-radius: var(--radius-control);
    background: var(--state-fail-soft);
  }
  .problems {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .problem :global(.icon),
  .problems :global(.icon) {
    flex: none;
    width: 14px;
    height: 14px;
    margin-top: 1px;
    color: var(--state-busy);
  }
  .problem :global(.icon) {
    color: var(--state-fail);
  }
</style>
