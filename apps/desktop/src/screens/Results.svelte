<script lang="ts">
  import type { IssueKind, Unchecked } from "../lib/api.ts";
  import FileEntry from "../lib/FileEntry.svelte";
  import { displayPath, revealHidden } from "../lib/path.ts";
  import { app } from "../lib/state.svelte.ts";

  const SHOWN_PER_GROUP = 50;

  const t = $derived(app.t);
  const threats = $derived(
    [...app.threats].sort(
      (a, b) => Number(b.verdict === "malicious") - Number(a.verdict === "malicious"),
    ),
  );
  const open = $derived(threats.filter((threat) => !threat.item));
  const groups = $derived.by(() => {
    const map = new Map<IssueKind, Unchecked[]>();
    for (const item of app.unchecked) {
      map.set(item.issue, [...(map.get(item.issue) ?? []), item]);
    }
    return [...map];
  });
</script>

<div class="screen">
  <h1>{t.resultsTitle}</h1>

  {#if threats.length > 0}
    {#if open.length > 0}
      <p>{t.resultsAdvice}</p>
      {#if threats.length > 1}
        <div>
          <button
            class="button primary"
            disabled={open.some((threat) => threat.moving)}
            onclick={() => app.moveToQuarantine(open)}
          >
            {t.quarantineAll}
          </button>
        </div>
      {/if}
    {:else}
      <p role="status">{t.resultsAllMoved}</p>
      <div>
        <button class="button" onclick={() => (app.screen = "quarantine")}>
          {t.openQuarantine}
        </button>
      </div>
    {/if}
    <ul class="threats">
      {#each threats as threat (threat.id)}
        <FileEntry path={threat.path} verdict={threat.verdict} detections={threat.detections}>
          {#if threat.item}
            <p class="muted">{t.inQuarantine}</p>
          {:else}
            {#if threat.problem}
              <p class="problem" role="alert">
                {t.errors[threat.problem.code] ?? t.errors.unknown}
                {threat.problem.detail}
              </p>
            {/if}
            <button
              class="button"
              disabled={threat.moving}
              onclick={() => app.moveToQuarantine([threat])}
            >
              {threat.moving ? t.movingToQuarantine : t.moveToQuarantine}
            </button>
          {/if}
        </FileEntry>
      {/each}
    </ul>
    {#if app.lastScan && app.lastScan.threats > threats.length}
      <p class="muted">{t.listShortened(app.number(threats.length))}</p>
    {/if}
  {:else}
    <p class="muted">{app.hasResults ? t.resultsNone : t.resultsEmpty}</p>
  {/if}

  {#if groups.length > 0}
    <section>
      <h2>{t.uncheckedTitle}</h2>
      {#each groups as [issue, items] (issue)}
        <details>
          <summary>{t.issues[issue]} ({app.number(items.length)})</summary>
          <ul class="paths muted selectable">
            {#each items.slice(0, SHOWN_PER_GROUP) as item, index (index)}
              <li>
                {displayPath(item.path)}
                {#if item.member}
                  <br />{t.insideArchive(revealHidden(item.member))}
                {/if}
              </li>
            {/each}
            {#if items.length > SHOWN_PER_GROUP}
              <li>{t.uncheckedMore(app.number(items.length - SHOWN_PER_GROUP))}</li>
            {/if}
          </ul>
        </details>
      {/each}
    </section>
  {/if}
</div>

<style>
  .threats {
    display: flex;
    flex-direction: column;
    gap: 1.5rem;
  }

  .problem {
    flex-basis: 100%;
    color: var(--danger);
  }

  .paths {
    font-size: 0.8125rem;
    overflow-wrap: anywhere;
  }

  section {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  summary {
    padding-block: 0.375rem;
  }

  .paths {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    padding: 0.25rem 0 0.75rem 1rem;
  }
</style>
