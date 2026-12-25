<script lang="ts">
  import { onMount } from "svelte";

  import {
    type AppError,
    listProtected,
    protect,
    protectAgain,
    type ProtectedItem,
    toAppError,
    unprotect,
  } from "../lib/api.ts";
  import { splitPath } from "../lib/path.ts";
  import { app } from "../lib/state.svelte.ts";

  const t = $derived(app.t);

  let items = $state.raw<ProtectedItem[] | null>(null);
  let busy = $state(false);
  let problem = $state<AppError | null>(null);

  onMount(() => void run(listProtected));

  /** Every action returns the new list, with the state read from the disk. */
  async function run(work: () => Promise<ProtectedItem[]>) {
    busy = true;
    problem = null;
    try {
      items = await work();
    } catch (error) {
      problem = toAppError(error);
      items = await listProtected().catch(() => items);
    }
    busy = false;
  }
</script>

<div class="screen">
  <h1>{t.protectTitle}</h1>
  <p>{t.protectHelp}</p>

  <div class="actions">
    <button class="button primary" disabled={busy} onclick={() => run(() => protect(true))}>
      {t.protectFolder}
    </button>
    <button class="button" disabled={busy} onclick={() => run(() => protect(false))}>
      {t.protectFile}
    </button>
  </div>

  {#if problem}
    <p class="problem" role="alert">
      {t.errors[problem.code] ?? t.errors.unknown}
      {problem.detail}
    </p>
  {/if}

  {#if items && items.length > 0}
    <ul>
      {#each items as item (JSON.stringify(item.path))}
        <li>
          <div>
            <strong class="selectable">{splitPath(item.path).name}</strong>
            <span class="folder muted selectable">{splitPath(item.path).folder}</span>
            <span class={{ problem: item.state === "unlocked", muted: item.state !== "unlocked" }}>
              {t.protectStates[item.state]}
            </span>
          </div>
          <div class="actions">
            {#if item.state === "unlocked"}
              <button
                class="button"
                disabled={busy}
                onclick={() => run(() => protectAgain(item.path))}
              >
                {t.protectAgain}
              </button>
            {/if}
            <button
              class="button"
              disabled={busy}
              onclick={() => run(() => unprotect(item.path))}
            >
              {item.state === "locked" ? t.unprotect : t.remove}
            </button>
          </div>
        </li>
      {/each}
    </ul>
  {:else if items}
    <p class="muted">{t.protectEmpty}</p>
  {/if}
</div>

<style>
  li {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding-block: 0.75rem;
    border-top: 1px solid var(--line);
  }

  li > div:first-child {
    display: flex;
    flex-direction: column;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .folder {
    font-size: 0.8125rem;
  }

  .actions {
    display: flex;
    flex: none;
    gap: 0.5rem;
  }

  .problem {
    color: var(--danger);
  }
</style>
