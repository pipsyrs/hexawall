<script lang="ts">
  import { openPage, type Page } from "../lib/api.ts";
  import Emblem from "../lib/Emblem.svelte";
  import Spinner from "../lib/Spinner.svelte";
  import { app } from "../lib/state.svelte.ts";

  const t = $derived(app.t);
  const facts = $derived([
    [t.aboutVersion, app.info.version],
    [t.aboutSystem, app.info.system],
    [t.aboutDeveloper, "pipsyrs"],
    [t.aboutLicense, "MIT"],
    [t.aboutWebsite, app.info.homepage],
  ]);
  const pages = $derived<[Page, string][]>([
    ["home", t.aboutSource],
    ["releases", t.aboutReleases],
    ["issues", t.aboutIssues],
    ["license", t.aboutReadLicense],
  ]);

  async function open(page: Page) {
    try {
      await openPage(page);
      app.tell(t.pageOpened);
    } catch (error) {
      app.fail(error);
    }
  }
</script>

<div class="screen">
  <h1>{t.aboutTitle}</h1>

  <div class="intro">
    <span class="mark"><Emblem /></span>
    <div>
      <h2>HexaWall</h2>
      <p>{t.aboutText}</p>
    </div>
  </div>

  <dl>
    {#each facts as [name, value] (name)}
      <div>
        <dt class="muted">{name}</dt>
        <dd class="selectable">{value}</dd>
      </div>
    {/each}
  </dl>

  <div class="actions">
    <button
      class="button primary"
      disabled={app.updatePhase !== "idle"}
      onclick={() => app.checkUpdate()}
    >
      {#if app.updatePhase === "checking"}<Spinner />{t.checking}{:else}{t.checkNow}{/if}
    </button>
    {#each pages as [page, label] (page)}
      <button class="button" onclick={() => open(page)}>{label}</button>
    {/each}
  </div>

  <p class="muted">{t.betaNotice}</p>
</div>

<style>
  .intro {
    display: flex;
    align-items: center;
    gap: 1.25rem;
  }

  .mark {
    flex: none;
    width: 4.5rem;
  }

  dl > div {
    display: grid;
    grid-template-columns: 10rem minmax(0, 1fr);
    gap: 1rem;
    padding-block: 0.625rem;
    border-top: 1px solid var(--line);
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
</style>
