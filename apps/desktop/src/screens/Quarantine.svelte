<script lang="ts">
  import { onMount } from "svelte";

  import { type AppError, deleteItems, type Item, restoreItem, toAppError } from "../lib/api.ts";
  import FileEntry from "../lib/FileEntry.svelte";
  import { displayPath } from "../lib/path.ts";
  import { app } from "../lib/state.svelte.ts";

  const t = $derived(app.t);
  const items = $derived(app.quarantine.items);

  let busy = $state(false);
  /** The item, or everything, that waits for a yes. */
  let asking = $state<{ id: string | "all"; action: "restore" | "delete" } | null>(null);
  let problem = $state<{ id: string; error: AppError } | null>(null);
  let restoredTo = $state<string | null>(null);

  /** Another folder helps against these, but not against a damaged copy. */
  const MOVABLE = ["restore_exists", "restore_no_folder", "file_denied"];

  onMount(() => void app.loadQuarantine());

  async function run(id: string, work: () => Promise<void>) {
    busy = true;
    asking = null;
    problem = null;
    restoredTo = null;
    try {
      await work();
    } catch (error) {
      problem = { id, error: toAppError(error) };
    }
    await app.loadQuarantine();
    busy = false;
  }

  const restore = (item: Item, elsewhere = false) =>
    run(item.id, async () => {
      const path = await restoreItem(item.id, elsewhere);
      if (path === null) return;
      restoredTo = displayPath(path);
      app.markRestored(item.id);
    });

  const remove = (id: string, ids: string[]) => run(id, () => deleteItems(ids));

</script>

<div class="screen">
  <h1>{t.quarantineTitle}</h1>

  {#if restoredTo !== null}
    <p role="status" class="path">{t.restored(restoredTo)}</p>
  {/if}

  {#if items.length > 0}
    <p>{t.quarantineHelp}</p>
    <ul>
      {#each items as item (item.id)}
        <FileEntry path={item.path} verdict={item.verdict} detections={item.detections}>
          {#if problem?.id === item.id}
            <p class="note problem" role="alert">
              {t.errors[problem.error.code] ?? t.errors.unknown}
              {problem.error.detail}
            </p>
          {:else}
            <p class="note muted">{t.movedOn(app.dateTime(item.quarantinedAt), app.fileSize(item.size))}</p>
          {/if}
          {#if asking?.id === item.id}
            <p class="note">
              {asking.action === "delete" ? t.deleteConfirm : t.restoreConfirm}
            </p>
            {#if asking.action === "delete"}
              <button class="button danger" onclick={() => remove(item.id, [item.id])}>
                {t.deleteItem}
              </button>
            {:else}
              <button class="button danger" onclick={() => restore(item)}>{t.restore}</button>
            {/if}
            <button class="button" onclick={() => (asking = null)}>{t.cancel}</button>
          {:else}
            {#if problem?.id === item.id && MOVABLE.includes(problem.error.code)}
              <button class="button" disabled={busy} onclick={() => restore(item, true)}>
                {t.restoreElsewhere}
              </button>
            {:else}
              <button
                class="button"
                disabled={busy}
                onclick={() => (asking = { id: item.id, action: "restore" })}>{t.restore}</button
              >
            {/if}
            <button
              class="button"
              disabled={busy}
              onclick={() => (asking = { id: item.id, action: "delete" })}>{t.deleteItem}</button
            >
          {/if}
        </FileEntry>
      {/each}
    </ul>

    {#if items.length > 1}
      <div class="all">
        {#if asking?.id === "all"}
          <p class="note">{t.deleteAllConfirm(app.number(items.length))}</p>
          <button
            class="button danger"
            onclick={() =>
              remove(
                "all",
                items.map((item) => item.id),
              )}>{t.deleteAll}</button
          >
          <button class="button" onclick={() => (asking = null)}>{t.cancel}</button>
        {:else}
          <button
            class="button"
            disabled={busy}
            onclick={() => (asking = { id: "all", action: "delete" })}>{t.deleteAll}</button
          >
        {/if}
      </div>
    {/if}
    {#if problem?.id === "all"}
      <p class="problem" role="alert">
        {t.errors[problem.error.code] ?? t.errors.unknown}
        {problem.error.detail}
      </p>
    {/if}
  {:else}
    <p class="muted">{t.quarantineEmpty}</p>
  {/if}

  {#if app.quarantine.damaged > 0}
    <p class="problem">{t.quarantineDamaged(app.number(app.quarantine.damaged))}</p>
  {/if}
</div>

<style>
  ul {
    display: flex;
    flex-direction: column;
    gap: 1.5rem;
  }

  .path {
    overflow-wrap: anywhere;
  }

  .note {
    flex-basis: 100%;
  }

  .note.muted {
    font-size: 0.8125rem;
  }

  .problem {
    color: var(--danger);
  }

  .all {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    padding-top: 1.25rem;
    border-top: 1px solid var(--line);
  }
</style>
