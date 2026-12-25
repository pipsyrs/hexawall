<script lang="ts">
  import en from "../../../../CHANGELOG.md?raw";
  import id from "../../../../CHANGELOG.id.md?raw";
  import { parseChangelog } from "./changelog.ts";
  import { app } from "./state.svelte.ts";

  const t = $derived(app.t);
  const releases = $derived(parseChangelog(app.settings.language === "id" ? id : en));
  const busy = $derived(app.updatePhase === "checking" || app.updatePhase === "installing");

  /** Notes come from the release file, so they are parsed the same way and shown as text. */
  const notes = $derived(parseChangelog(`## new\n${app.update?.notes ?? ""}`)[0]?.groups ?? []);

  const date = (iso: string) =>
    new Intl.DateTimeFormat(app.settings.language, { dateStyle: "long", timeZone: "UTC" }).format(
      new Date(iso),
    );
  const percent = (value: number) =>
    new Intl.NumberFormat(app.settings.language, { style: "percent" }).format(value / 100);
</script>

{#snippet changes(groups: { title: string; items: string[] }[])}
  {#each groups as group (group.title)}
    <h3>{group.title}</h3>
    <ul>
      {#each group.items as item, index (index)}
        <li>{item}</li>
      {/each}
    </ul>
  {/each}
{/snippet}

<div class="updates">
  <div class="status" aria-live="polite">
    {#if app.update}
      <strong>{t.updateAvailable(app.update.version)}</strong>
      <div class="changes">{@render changes(notes)}</div>
      {#if !app.info.canSelfUpdate}
        <p class="muted">{t.cannotSelfUpdate}</p>
      {:else if app.phase === "running"}
        <p class="muted">{t.updateBlockedByScan}</p>
      {/if}
      <button
        class="button primary"
        disabled={busy || !app.info.canSelfUpdate || app.phase === "running"}
        onclick={() => app.installUpdate()}
      >
        {#if app.updatePhase !== "installing"}
          {t.installUpdate}
        {:else if app.updatePercent === null}
          {t.downloadingUnknown}
        {:else}
          {t.downloading(percent(app.updatePercent))}
        {/if}
      </button>
    {:else}
      <p>
        {t.currentVersion(app.info.version)}
        {app.updatePhase === "current" ? t.upToDate : ""}
      </p>
      <button class="button" disabled={busy} onclick={() => app.checkUpdate()}>
        {app.updatePhase === "checking" ? t.checking : t.checkNow}
      </button>
    {/if}
  </div>

  <details>
    <summary>{t.changelogTitle}</summary>
    {#each releases as release (release.version)}
      <article>
        <header>
          <strong>{release.version}</strong>
          {#if release.date}<time class="muted" datetime={release.date}>{date(release.date)}</time>{/if}
        </header>
        <div class="changes selectable">{@render changes(release.groups)}</div>
      </article>
    {/each}
  </details>
</div>

<style>
  .updates,
  .status,
  article {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  .status {
    align-items: flex-start;
    padding-block: 0.75rem;
    border-top: 1px solid var(--line);
  }

  details {
    padding-top: 0.75rem;
    border-top: 1px solid var(--line);
  }

  summary {
    width: fit-content;
  }

  article {
    padding-block: 0.75rem 1rem;
  }

  header {
    display: flex;
    align-items: baseline;
    gap: 0.75rem;
  }

  header strong {
    color: var(--accent-text);
    font-size: 1.0625rem;
  }

  .changes h3 {
    margin-top: 0.5rem;
    font-size: 0.9375rem;
    font-weight: 650;
  }

  .changes ul {
    padding-inline-start: 1.125rem;
    list-style: disc;
  }

  .changes li {
    max-width: 68ch;
    margin-top: 0.25rem;
  }
</style>
