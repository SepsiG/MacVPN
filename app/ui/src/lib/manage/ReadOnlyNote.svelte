<script lang="ts">
  // A team catalog connection's note above its editor (spec 6): "Managed by the team catalog “…”", and, when the
  // editor saves the member's own sign-in, that it is theirs to change while the rest stays the catalog's.
  import Icon from '../Icon.svelte';
  import { tr } from '../l10n.svelte';

  let { reason, ownSignIn }: { reason: string; ownSignIn: boolean } = $props();
</script>

<p class="readonly-note" role="note">
  <Icon name="lock" />
  <span class="readonly-text">
    <span>{reason}</span>
    {#if ownSignIn}<span class="readonly-own">{tr('Your own sign-in can be changed here; the rest comes from the team catalog.')}</span>{/if}
  </span>
</p>
