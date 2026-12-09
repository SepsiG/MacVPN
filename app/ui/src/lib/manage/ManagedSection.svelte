<script lang="ts">
  // The "Managed configs" card in the Team catalogs pane: reads the managed folder's status when it opens, when a
  // sync changed it (the backend's `managed-status` event, also for a sync that changed no connection), when the
  // number of managed connections changes (a connection removed once it disconnected) and after "Sync now". No
  // timer: the backend syncs on the folder's own events.
  import { onMount } from 'svelte';
  import { managedApi, onManagedStatus, type ManagedView } from '../catalog/catalogApi';
  import { i18n } from '../l10n.svelte';
  import ManagedSectionView from './ManagedSectionView.svelte';

  let {
    managedCount,
  }: {
    /// The managed connections in the view model's rows: a change means a sync applied something.
    managedCount: number;
  } = $props();

  let view = $state<ManagedView | null>(null);
  let syncing = $state(false);
  let error = $state<string | null>(null);

  async function load() {
    view = await managedApi.view();
  }

  $effect(() => {
    void managedCount;
    load().catch(console.error);
  });

  onMount(() => {
    const unlisten = onManagedStatus(() => load().catch(console.error));
    return () => {
      unlisten.then((stop) => stop()).catch(console.error);
    };
  });

  async function sync() {
    if (syncing) return;
    syncing = true;
    error = null;
    try {
      view = await managedApi.syncNow();
    } catch (e) {
      error = typeof e === 'string' ? e : String(e);
    } finally {
      syncing = false;
    }
  }
</script>

<ManagedSectionView {view} language={i18n.language} {syncing} {error} onsync={() => sync().catch(console.error)} />
