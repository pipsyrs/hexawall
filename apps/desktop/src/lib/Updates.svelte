<script lang="ts">
  import en from "../../../../CHANGELOG.md?raw";
  import id from "../../../../CHANGELOG.id.md?raw";
  import { parseChangelog, parseNotes } from "./changelog.ts";
  import InstallButton from "./InstallButton.svelte";
  import ReleaseNotes from "./ReleaseNotes.svelte";
  import Spinner from "./Spinner.svelte";
  import { app } from "./state.svelte.ts";

  const t = $derived(app.t);
  const releases = $derived(parseChangelog(app.settings.language === "id" ? id : en));

  const date = (iso: string) =>
    new Intl.DateTimeFormat(app.settings.language, { dateStyle: "long", timeZone: "UTC" }).format(
      new Date(iso),
    );
</script>

<div class="updates">
  <div class="status" aria-live="polite">
    {#if app.update}
      <strong>{t.updateAvailable(app.update.version)}</strong>
      <div><ReleaseNotes groups={parseNotes(app.update.notes)} /></div>
      <InstallButton />
    {:else}
      <p>{t.currentVersion(app.info.version)}</p>
      <button
        class="button"
        disabled={app.updatePhase !== "idle"}
        onclick={() => app.checkUpdate()}
      >
        {#if app.updatePhase === "checking"}<Spinner />{t.checking}{:else}{t.checkNow}{/if}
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
        <div class="selectable"><ReleaseNotes groups={release.groups} /></div>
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
</style>
