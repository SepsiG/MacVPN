<script lang="ts">
  // **New → SoftEther…** (spec 2026-12-15-softether-wizard-design.md). Step 1, the form: checked here as the
  // backend checks it (softether.ts); **Next** asks the backend to read the server's certificate (one curl run, at
  // most 15 s). **Cancel** while it runs drops the answer (the run ends by itself). Step 2, the approval: subject,
  // issuer, validity, SHA-256 fingerprint and the warnings; **Trust and Create** saves the OpenVPN connection, the
  // backend selects it (its editor opens) and the wizard closes. A certificate that changed in between comes back
  // to step 2 with a line saying so. Nothing is saved before **Trust and Create** succeeds. Escape is **Cancel**
  // unless one of the window's alerts covers the wizard (`covered`). The focus goes to the Name field when the form
  // shows, to the first field with an error after a check, and to **Trust and Create** on the approval.
  import { api, type CertApprovalView, type SoftEtherFieldName } from '../api';
  import Icon from '../Icon.svelte';
  import { i18n, tr } from '../l10n.svelte';
  import Modal, { type ModalButton } from './Modal.svelte';
  import {
    approvalMessage,
    emptyForm,
    fieldErrorsOf,
    latest,
    toInput,
    validateForm,
    wizardError,
    type FieldErrors,
    type SoftEtherForm,
  } from './softether';

  let {
    covered = false,
    onclose,
  }: {
    /// One of the window's alerts is shown on top: Escape is left to it.
    covered?: boolean;
    onclose: () => void;
  } = $props();

  let form = $state<SoftEtherForm>(emptyForm());
  let errors = $state<FieldErrors>({});
  /// The line above the buttons: a read or save error, or "the certificate changed".
  let problem = $state<string | null>(null);
  /// Step 2's certificate; null: step 1.
  let view = $state<CertApprovalView | null>(null);
  let busy = $state(false);
  /// The running request: an answer to an older one (cancelled or replaced) is dropped.
  const requests = latest();

  let modal: ReturnType<typeof Modal> | undefined = $state();
  let fieldset: HTMLFieldSetElement | undefined = $state();
  let nameInput: HTMLInputElement | undefined = $state();

  $effect(() => {
    void errors; // runs again after every check, for its first field error
    if (busy || covered) return;
    if (view) modal?.focusPrimary();
    else (fieldset?.querySelector<HTMLInputElement>('[aria-invalid="true"]') ?? nameInput)?.focus();
  });

  /// The id of a field's error line, while it has one (its input's `aria-describedby`).
  const describedBy = (field: SoftEtherFieldName) => (errors[field] ? `softether-${field}-error` : undefined);

  async function next() {
    errors = validateForm(form, tr);
    problem = null;
    if (Object.keys(errors).length > 0) return;
    const mine = requests.start();
    busy = true;
    try {
      const approval = await api.softetherInspect(toInput(form));
      if (requests.isCurrent(mine)) view = approval;
    } catch (e) {
      if (requests.isCurrent(mine)) show(e);
    } finally {
      if (requests.isCurrent(mine)) busy = false;
    }
  }

  async function create() {
    if (!view) return;
    const mine = requests.start();
    busy = true;
    problem = null;
    try {
      await api.softetherCreate(toInput(form), view.sha256);
      if (requests.isCurrent(mine)) onclose();
    } catch (e) {
      if (requests.isCurrent(mine)) show(e);
    } finally {
      if (requests.isCurrent(mine)) busy = false;
    }
  }

  function show(e: unknown) {
    const error = wizardError(e);
    if (error.type === 'invalid') {
      errors = fieldErrorsOf(error.fields);
      view = null;
    } else if (error.type === 'changed') {
      view = error.view;
      problem = error.message;
    } else {
      problem = error.message;
    }
  }

  function back() {
    view = null;
    problem = null;
  }

  function cancel() {
    requests.drop();
    if (busy) busy = false;
    else onclose();
  }

  // While the certificate is read only Cancel is offered (it drops the answer); while the connection is saved
  // nothing is (the save is not undone by closing).
  const buttons = $derived.by((): ModalButton[] => {
    if (busy) return view ? [] : [{ label: tr('Cancel'), kind: 'cancel', action: cancel }];
    if (view) {
      return [
        { label: tr('Cancel'), kind: 'cancel', action: cancel },
        { label: tr('Back'), action: back },
        { label: tr('Trust and Create'), kind: 'primary', action: () => create().catch(console.error) },
      ];
    }
    return [
      { label: tr('Cancel'), kind: 'cancel', action: cancel },
      { label: tr('Next'), kind: 'primary', action: () => next().catch(console.error) },
    ];
  });
</script>

{#snippet fieldError(field: SoftEtherFieldName)}
  {#if errors[field]}<p class="error" id={`softether-${field}-error`}>{errors[field]}</p>{/if}
{/snippet}

<Modal
  bind:this={modal}
  active={!covered}
  title={view ? tr("Check the Server's Certificate") : tr('New SoftEther Connection')}
  message={view ? approvalMessage(view, i18n.language, tr) : ''}
  {buttons}
>
  {#if view}
    {#each view.warnings as warning (warning)}
      <p class="warn"><Icon name="warning" /><span>{warning}</span></p>
    {/each}
    {#if busy}<p class="note" role="status">{tr('Checking the certificate and saving…')}</p>{/if}
  {:else}
    <fieldset class="softether" disabled={busy} bind:this={fieldset}>
      <label class="field">
        <span>{tr('Name')}</span>
        <input
          type="text"
          autocomplete="off"
          placeholder={tr('Empty: the host name.')}
          bind:this={nameInput}
          aria-invalid={errors.name ? 'true' : undefined}
          aria-describedby={describedBy('name')}
          bind:value={form.name}
        />
      </label>
      {@render fieldError('name')}
      <label class="field">
        <span>{tr('Host name or IP address')}</span>
        <input
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="vpn.example.com"
          aria-invalid={errors.host ? 'true' : undefined}
          aria-describedby={describedBy('host')}
          bind:value={form.host}
        />
      </label>
      {@render fieldError('host')}
      <label class="field">
        <span>{tr('Port')}</span>
        <input
          type="text"
          inputmode="numeric"
          autocomplete="off"
          aria-invalid={errors.port ? 'true' : undefined}
          aria-describedby={describedBy('port')}
          bind:value={form.port}
        />
      </label>
      {@render fieldError('port')}
      <label class="field">
        <span>{tr('HUB (virtual hub)')}</span>
        <input
          type="text"
          autocomplete="off"
          spellcheck="false"
          aria-invalid={errors.hub ? 'true' : undefined}
          aria-describedby={describedBy('hub')}
          bind:value={form.hub}
        />
      </label>
      {@render fieldError('hub')}
      <label class="field">
        <span>{tr('Username')}</span>
        <input
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder={tr('Without @HUB: the wizard adds it.')}
          aria-invalid={errors.user ? 'true' : undefined}
          aria-describedby={describedBy('user')}
          bind:value={form.user}
        />
      </label>
      {@render fieldError('user')}
      <label class="field">
        <span>{tr('Password')}</span>
        <input
          type="password"
          autocomplete="off"
          placeholder={tr('Empty: asked when connecting.')}
          aria-invalid={errors.password ? 'true' : undefined}
          aria-describedby={describedBy('password')}
          bind:value={form.password}
        />
      </label>
      {@render fieldError('password')}
    </fieldset>
    {#if busy}<p class="note" role="status">{tr("Reading the server's certificate…")}</p>{/if}
  {/if}
  {#if problem}<p class="error" role="alert">{problem}</p>{/if}
</Modal>

<style>
  .softether {
    display: grid;
    gap: var(--space-3);
    margin: 0 0 var(--space-3);
    padding: 0;
    border: 0;
  }
  .field {
    display: grid;
    grid-template-columns: minmax(120px, 34%) 1fr;
    align-items: center;
    gap: var(--space-3);
  }
  .field > span:first-child,
  .note {
    color: var(--secondary);
  }
  .note,
  .error,
  .warn {
    margin: var(--space-2) 0 0;
    font-size: var(--text-md);
  }
  .error {
    color: var(--state-fail-text);
  }
  .warn {
    display: flex;
    gap: var(--space-2);
    align-items: flex-start;
    color: var(--state-busy-text);
  }
</style>
