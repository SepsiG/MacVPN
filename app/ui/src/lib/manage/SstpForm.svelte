<script lang="ts">
  // SSTP: the config as a form, the password in the vault, the server certificate mode with the CA file
  // (the Swift `SSTPConfigForm`). WinVPN (the backend's `platform` notes): "No verification" is disabled with
  // Windows' reason, a custom CA can be trusted in Windows (or is shown as trusted), and the reasons Windows cannot
  // connect the settings are shown above the form. The custom CA's certificates are listed with their details.
  import type { SstpFields } from '../api';
  import Certificates from './Certificates.svelte';
  import { i18n, tr } from '../l10n.svelte';
  import CredentialSelector from './CredentialSelector.svelte';
  import type { EditorSession } from './session.svelte';
  import OtpFields from './OtpFields.svelte';
  import DnsFields from './DnsFields.svelte';
  import { visible as dnsVisible } from './dnsFields';
  import PlatformNotes from './PlatformNotes.svelte';
  import ReadOnlyNote from './ReadOnlyNote.svelte';
  import TrustCa from './TrustCa.svelte';
  import SecretField from './SecretField.svelte';
  import Status from './Status.svelte';

  let { session }: { session: EditorSession } = $props();

  const fields = $derived(session.fields as SstpFields);
  const view = $derived(session.view);
  /// A team catalog's connection: the catalog's settings are read-only; the member's own sign-in (`teamSignIn`: the
  /// password, and the user name when the config's `user=` is the credential slot's placeholder) is saved, unless
  /// the catalog provides a shared account.
  const readOnly = $derived(view?.readOnly ?? null);
  const locked = $derived(readOnly !== null);
  /// The user name field is the member's own (a team connection on a credential slot): a linked credential gives
  /// both the user name and the password.
  const ownUser = $derived(locked && (view?.teamSignIn?.user ?? false));
  /// The team catalog provides the user name and password (a shared account): shown, never editable.
  const sharedAccount = $derived(view?.teamSignIn?.sharedAccount ?? false);
  const platform = $derived(view?.platform);

  // As the Swift number field: an input that is not a whole number keeps the previous port.
  function setPort(event: Event) {
    const raw = (event.currentTarget as HTMLInputElement).value.trim();
    if (/^-?\d{1,18}$/.test(raw)) fields.port = Number.parseInt(raw, 10);
  }
</script>

<div class="form">
  {#if readOnly}
    <ReadOnlyNote reason={readOnly} ownSignIn={!sharedAccount} />
  {/if}
  <PlatformNotes {platform} part="reasons" />
  <section>
    <label class="field"><span>{tr('Name')}</span><input type="text" disabled={locked} bind:value={fields.name} /></label>
    <label class="field">
      <span>{tr('Server')}</span><input type="text" placeholder="vpn.example.com" autocomplete="off" disabled={locked} bind:value={fields.server} />
    </label>
    <label class="field">
      <span>{tr('Port')}</span><input type="text" inputmode="numeric" disabled={locked} value={String(fields.port)} onchange={setPort} />
    </label>
    <label class="field">
      <span>{tr('Username')}</span><input type="text" autocomplete="off" disabled={locked && (!ownUser || view?.credential != null)} bind:value={fields.user} />
    </label>
    <CredentialSelector item={session.id} credential={view?.credential ?? null} passwordOnly={!ownUser && !sharedAccount} disabled={sharedAccount} onchanged={() => session.open()} />
    {#if !view?.credential}
      <label class="field">
        <span>{tr('Password')}</span>
        <SecretField label={tr('Password')} stored={view?.hasStoredSecret.password ?? false} disabled={sharedAccount} bind:value={fields.password} />
      </label>
      {#if sharedAccount}
        <p class="note shared-account">{tr('Provided by the team catalog')}</p>
      {/if}
    {/if}
    {#if view?.passwordRule}
      <p class="error">{view.passwordRule}</p>
    {/if}
    <p class="note">{tr('The password is stored in the vault. Use user@domain instead of DOMAIN\\user.')}</p>
  </section>
  <fieldset class="lock" disabled={locked}>
    <section>
      <label class="field">
        <span>{tr('Server certificate')}</span>
        <select bind:value={fields.cert}>
          <option value="system">{tr('System CA')}</option>
          <option value="ca">{tr('Custom CA file')}</option>
          <option
            value="insecure"
            disabled={platform?.insecureCert ? fields.cert !== 'insecure' : false}
            title={platform?.insecureCert ?? undefined}>{tr('No verification')}</option
          >
        </select>
      </label>
      {#if fields.cert === 'system'}
        <p class="note">
          {tr("Uses the CA certificates of Homebrew's OpenSSL, not the macOS Keychain. For a company CA, choose a custom CA file.")}
        </p>
      {:else if fields.cert === 'ca'}
        <div class="row">
          {#if (view?.certCount ?? 0) > 0}
            <span class="ok">{tr('Certificates loaded: %lld', view?.certCount ?? 0)}</span>
          {:else}
            <span class="warn">{tr('No CA certificate loaded')}</span>
          {/if}
          <span class="spacer"></span>
          <button onclick={() => session.chooseCa().catch(console.error)}>{tr('Choose PEM File…')}</button>
        </div>
        {#if platform?.trustCa && (view?.certCount ?? 0) > 0}
          <div class="row">
            <span class="spacer"></span>
            <TrustCa id={session.id} pick={false} trusted={platform.caTrusted} onchanged={() => session.open()} />
          </div>
        {/if}
        {#if view?.importError}
          <p class="error">{view.importError}</p>
        {/if}
        {#if view?.certificates}
          <Certificates certificates={view.certificates} />
        {/if}
      {:else}
        <p class="error">
          {tr("The server's certificate is not verified. Anyone between you and the server can impersonate it and capture your login. Use this only for testing.")}
        </p>
      {/if}
    </section>
    <section>
      <h2>{tr('One-time code (MFA)')}</h2>
      <OtpFields bind:otp={fields.otp} />
    </section>
    <section>
      <label class="check"><input type="checkbox" bind:checked={fields.routeAll} />{tr('Send all traffic over VPN')}</label>
      <label class="check"><input type="checkbox" bind:checked={fields.peerDns} />{tr("Use the server's DNS")}</label>
    </section>
    {#if fields.dns && dnsVisible(i18n.platform.os, 'sstp', fields.dns)}
      <section>
        <h2>{tr('DNS')}</h2>
        <DnsFields bind:dns={fields.dns} fullTunnel={view?.dnsFullTunnel} />
      </section>
    {/if}
  </fieldset>
  <section>
    {#if view && view.issues.length > 0}
      <ul class="issues">
        {#each view.issues as issue, i (i)}
          <li>{issue}</li>
        {/each}
      </ul>
    {/if}
    <div class="footer">
      <Status dirty={view?.dirty ?? false} savedAt={view?.savedAt ?? null} />
      <span class="spacer"></span>
      <button class="primary" onclick={() => session.save().catch(console.error)}>{tr('Save')}</button>
    </div>
  </section>
</div>
