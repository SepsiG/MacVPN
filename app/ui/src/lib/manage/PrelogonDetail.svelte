<script lang="ts">
  // WinVPN's pre-logon connection (spec 2026-12-09-win-prelogon-design.md 3.4): started on the Windows sign-in
  // screen and handed to this user at sign-in. Not stored and not editable: its state, traffic and log, and
  // Disconnect. A code the server still asks for comes up in the usual code prompt.
  import { api, type Choice, type LogFilter, type Notice, type Row } from '../api';
  import { tr } from '../l10n.svelte';
  import TypeIcon from '../TypeIcon.svelte';
  import TrafficLine from '../TrafficLine.svelte';
  import type { TrafficView } from '../traffic';
  import { statusLine } from '../status';
  import LogPanel from './LogPanel.svelte';
  import { prelogonCanDisconnect } from '../prelogon';

  let {
    row,
    traffic = null,
    filters,
    onnotice,
  }: {
    row: Row;
    traffic?: TrafficView | null;
    filters: Choice<LogFilter>[];
    onnotice: (n: Notice) => void;
  } = $props();

  /// Read at each view model update (no timer of its own: the uptime moves on with the status polls).
  const line = $derived(statusLine(row, Date.now()));

  function disconnect() {
    api.disconnect(row.id).catch(console.error);
  }
</script>

<div class="prelogon-detail">
  <div class="intro">
    <div class="head">
      <TypeIcon kind="openvpn" state={row.state} size="lg" />
      <div class="title">
        <h1>{row.name}</h1>
        <p class="secondary">{line.status ? `${row.typeLabel} · ${line.status}` : row.typeLabel}</p>
        {#if traffic && row.state === 'connected'}<TrafficLine {traffic} size="md" />{/if}
      </div>
      <button onclick={disconnect} disabled={!prelogonCanDisconnect(row)}>{tr('Disconnect')}</button>
    </div>
    <p class="about">{tr('Started on the Windows sign-in screen. It cannot be edited here; you can disconnect it.')}</p>
  </div>
  <div class="log">
    <LogPanel id={row.id} name={row.name} {filters} {onnotice} />
  </div>
</div>

<style>
  .prelogon-detail {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .intro {
    --badge-ring: var(--background);
    padding: 18px var(--space-7) 14px;
    display: flex;
    flex-direction: column;
    gap: var(--space-5);
  }
  .head {
    display: flex;
    align-items: center;
    gap: var(--space-5);
  }
  .title {
    flex: 1;
    min-width: 0;
  }
  h1 {
    font-size: var(--text-xl);
    font-weight: 650;
    letter-spacing: -0.01em;
    margin: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .intro p {
    margin: 0;
  }
  .title p {
    font-size: var(--text-md);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .about {
    padding: 10px 12px;
    border-radius: var(--radius-control);
    background: var(--surface-sunken);
    color: var(--secondary);
    font-size: var(--text-md);
  }
  .log {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
</style>
