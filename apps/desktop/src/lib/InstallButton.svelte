<script lang="ts">
  import Spinner from "./Spinner.svelte";
  import { app } from "./state.svelte.ts";

  const t = $derived(app.t);
  const installing = $derived(app.updatePhase === "installing");
  const percent = (value: number) =>
    new Intl.NumberFormat(app.settings.language, { style: "percent" }).format(value / 100);
</script>

{#if !app.info.canSelfUpdate}
  <p class="muted">{t.cannotSelfUpdate}</p>
{:else if app.phase === "running"}
  <p class="muted">{t.updateBlockedByScan}</p>
{/if}
<button
  class="button primary"
  disabled={app.updatePhase !== "idle" || !app.info.canSelfUpdate || app.phase === "running"}
  onclick={() => app.installUpdate()}
>
  {#if !installing}
    {t.installUpdate}
  {:else}
    <Spinner />{app.updatePercent === null
      ? t.downloadingUnknown
      : t.downloading(percent(app.updatePercent))}
  {/if}
</button>
