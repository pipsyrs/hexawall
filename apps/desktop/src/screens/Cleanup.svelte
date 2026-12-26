<script lang="ts">
  import { onMount } from "svelte";
  import { SvelteSet } from "svelte/reactivity";

  import { type Cleaned, cleanJunk, findJunk, type Junk, type JunkCategory } from "../lib/api.ts";
  import Spinner from "../lib/Spinner.svelte";
  import { app } from "../lib/state.svelte.ts";

  const t = $derived(app.t);

  let phase = $state<"looking" | "ready" | "asking" | "cleaning">("looking");
  let found = $state<Junk[]>([]);
  let cleaned = $state<Cleaned | null>(null);
  /** The trash and app caches may hold things people still want, so those are opt-in. */
  const chosen = new SvelteSet<JunkCategory>([
    "temporary",
    "thumbnails",
    "browsers",
    "crash_reports",
  ]);

  const junk = $derived(found.filter((item) => item.files > 0));
  const selected = $derived(junk.filter((item) => chosen.has(item.category)));
  const total = $derived(selected.reduce((sum, item) => sum + item.bytes, 0));

  onMount(() => void look());

  async function look() {
    phase = "looking";
    try {
      found = await findJunk();
    } catch (error) {
      app.fail(error);
    }
    phase = "ready";
  }

  async function clean() {
    phase = "cleaning";
    try {
      cleaned = await cleanJunk(selected.map((item) => item.category));
      app.tell(t.junkCleaned(app.fileSize(cleaned.removed.bytes)));
      if (cleaned.failed > 0) {
        app.tell(t.junkFailed(cleaned.failed, app.number(cleaned.failed)), { kind: "info" });
      }
    } catch (error) {
      app.fail(error);
    }
    await look();
  }

  function toggle(category: JunkCategory) {
    if (!chosen.delete(category)) chosen.add(category);
    phase = "ready";
  }
</script>

<div class="screen">
  <h1>{t.cleanupTitle}</h1>

  <div aria-live="polite">
    {#if phase === "looking"}
      <p><Spinner />{t.junkLooking}</p>
    {:else if phase === "cleaning"}
      <p><Spinner />{t.junkCleaning}</p>
    {:else}
      {#if cleaned}
        <p>{t.junkCleaned(app.fileSize(cleaned.removed.bytes))}</p>
        {#if cleaned.failed > 0}
          <p class="muted">{t.junkFailed(cleaned.failed, app.number(cleaned.failed))}</p>
        {/if}
      {/if}
      {#if junk.length === 0}
        <p class="muted">{t.junkNone}</p>
      {:else if !cleaned}
        <p>{t.junkHelp}</p>
      {/if}
    {/if}
  </div>

  {#if junk.length > 0}
    <ul>
      {#each junk as item (item.category)}
        <li>
          <label>
            <input
              type="checkbox"
              checked={chosen.has(item.category)}
              disabled={phase === "looking" || phase === "cleaning"}
              onchange={() => toggle(item.category)}
            />
            <span class="text">
              {t.junk[item.category].name}
              <span class="help muted">{t.junk[item.category].help}</span>
              {#if item.category === "app_caches" && item.parts.length > 0}
                <span class="help muted parts">
                  {t.junkLargest(
                    item.parts
                      .map((part) => `${part.name} (${app.fileSize(part.bytes)})`)
                      .join(", "),
                  )}
                </span>
              {/if}
            </span>
            <span class="size">{app.fileSize(item.bytes)}</span>
          </label>
        </li>
      {/each}
    </ul>

    <div class="actions">
      {#if phase === "asking"}
        <p>{t.junkConfirm}</p>
        <button class="button danger" onclick={clean}>{t.junkClean(app.fileSize(total))}</button>
        <button class="button" onclick={() => (phase = "ready")}>{t.cancel}</button>
      {:else}
        <button
          class="button primary"
          disabled={phase !== "ready" || selected.length === 0}
          onclick={() => (phase = "asking")}
        >
          {selected.length > 0 ? t.junkClean(app.fileSize(total)) : t.junkCleanNothing}
        </button>
      {/if}
    </div>
  {:else if phase === "ready"}
    <div class="actions">
      <button class="button" onclick={look}>{t.junkLookAgain}</button>
    </div>
  {/if}
</div>

<style>
  li {
    border-top: 1px solid var(--line);
  }

  li:last-child {
    border-bottom: 1px solid var(--line);
  }

  label {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    gap: 0.875rem;
    align-items: start;
    padding-block: 0.75rem;
  }

  input {
    width: 1.25rem;
    height: 1.25rem;
    margin: 0.125rem 0 0;
    accent-color: var(--accent-fill);
  }

  .help {
    display: block;
    font-size: 0.8125rem;
  }

  .parts {
    overflow-wrap: anywhere;
  }

  .size {
    font-variant-numeric: tabular-nums;
    font-weight: 550;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .actions p {
    flex-basis: 100%;
  }
</style>
