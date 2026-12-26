<script lang="ts">
  import { onMount } from "svelte";

  import { type AppError, deleteItems, type Item, restoreItem, toAppError } from "../lib/api.ts";
  import FileEntry from "../lib/FileEntry.svelte";
  import { displayPath } from "../lib/path.ts";
  import Spinner from "../lib/Spinner.svelte";
  import { app } from "../lib/state.svelte.ts";

  const t = $derived(app.t);
  const items = $derived(app.quarantine.items);

  let busy = $state(false);
  let loading = $state(true);
  /** What the running action does, and to which item. */
  let working = $state<{ id: string; action: "restore" | "delete" } | null>(null);
  /** The item, or everything, that waits for a yes. */
  let asking = $state<{ id: string | "all"; action: "restore" | "delete" } | null>(null);
  let problem = $state<{ id: string; error: AppError } | null>(null);

  /** Another folder helps against these, but not against a damaged copy. */
  const MOVABLE = ["restore_exists", "restore_no_folder", "file_denied"];

  onMount(async () => {
    await app.loadQuarantine();
    loading = false;
  });

  async function run(
    id: string,
    action: "restore" | "delete",
    work: () => Promise<void>,
  ) {
    busy = true;
    working = { id, action };
    asking = null;
    problem = null;
    try {
      await work();
    } catch (error) {
      problem = { id, error: toAppError(error) };
      app.fail(error);
    }
    await app.loadQuarantine();
    busy = false;
    working = null;
  }

  const restore = (item: Item, elsewhere = false) =>
    run(item.id, "restore", async () => {
      const path = await restoreItem(item.id, elsewhere);
      if (path === null) return;
      app.markRestored(item.id);
      app.tell(t.restored(displayPath(path)));
    });

  const remove = (id: string, ids: string[]) =>
    run(id, "delete", async () => {
      await deleteItems(ids);
      app.tell(t.deleted);
    });

</script>

<div class="screen">
  <h1>{t.quarantineTitle}</h1>

  {#if loading && items.length === 0}
    <p role="status"><Spinner />{t.loading}</p>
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
          {#if working?.id === item.id}
            <p role="status">
              <Spinner />{working.action === "restore" ? t.restoring : t.deleting}
            </p>
          {:else if asking?.id === item.id}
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
        {#if working?.id === "all"}
          <p role="status"><Spinner />{t.deleting}</p>
        {:else if asking?.id === "all"}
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
  {:else if !loading}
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
