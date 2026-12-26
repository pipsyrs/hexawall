<script lang="ts">
  import { parseNotes } from "./changelog.ts";
  import InstallButton from "./InstallButton.svelte";
  import ReleaseNotes from "./ReleaseNotes.svelte";
  import { app } from "./state.svelte.ts";

  const t = $derived(app.t);
  const installing = $derived(app.updatePhase === "installing");
  let dialog = $state<HTMLDialogElement>();

  $effect(() => {
    if (app.askingUpdate && app.update) dialog?.showModal();
    else dialog?.close();
  });
</script>

<dialog
  bind:this={dialog}
  aria-labelledby="update-title"
  oncancel={(event) => {
    if (installing) event.preventDefault();
  }}
  onclose={() => (app.askingUpdate = false)}
>
  {#if app.update}
    <h2 id="update-title">{t.updateAvailable(app.update.version)}</h2>
    <p class="muted">{t.currentVersion(app.info.version)}</p>
    <div class="notes"><ReleaseNotes groups={parseNotes(app.update.notes)} /></div>
    <div class="actions">
      <InstallButton />
      <button class="button" disabled={installing} onclick={() => (app.askingUpdate = false)}>
        {t.updateLater}
      </button>
    </div>
  {/if}
</dialog>

<style>
  dialog {
    width: min(34rem, calc(100vw - 3rem));
    max-height: calc(100vh - 3rem);
    padding: 1.5rem;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: var(--surface);
    color: var(--text);
  }

  dialog[open] {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  dialog::backdrop {
    background: rgb(0 0 0 / 45%);
  }

  .notes {
    min-height: 0;
    overflow-y: auto;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
  }

  .actions :global(p) {
    flex-basis: 100%;
  }
</style>
