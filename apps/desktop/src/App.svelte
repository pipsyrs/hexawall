<script lang="ts">
  import { onMount } from "svelte";

  import { activity } from "./lib/activity.svelte.ts";
  import Emblem from "./lib/Emblem.svelte";
  import { app, type Screen } from "./lib/state.svelte.ts";
  import Toasts from "./lib/Toasts.svelte";
  import UpdateDialog from "./lib/UpdateDialog.svelte";
  import About from "./screens/About.svelte";
  import Cleanup from "./screens/Cleanup.svelte";
  import Protect from "./screens/Protect.svelte";
  import Quarantine from "./screens/Quarantine.svelte";
  import Results from "./screens/Results.svelte";
  import Scan from "./screens/Scan.svelte";
  import Settings from "./screens/Settings.svelte";

  let ready = $state(false);

  onMount(async () => {
    await app.start();
    ready = true;
  });

  $effect(() => app.applyTheme());

  const screens = $derived<[Screen, string][]>([
    ["scan", app.t.navScan],
    ["results", app.t.navResults],
    ["quarantine", app.t.navQuarantine],
    ["cleanup", app.t.navCleanup],
    ["protect", app.t.navProtect],
    ["settings", app.t.navSettings],
    ["about", app.t.navAbout],
  ]);
</script>

{#if ready}
  <div class="frame">
    <nav>
      <div class="brand">
        <span class="mark"><Emblem /></span>
        HexaWall
      </div>
      <ul>
        {#each screens as [screen, label] (screen)}
          <li>
            <button
              class="tab"
              aria-current={app.screen === screen ? "page" : undefined}
              onclick={() => (app.screen = screen)}
            >
              {label}
              {#if screen === "results" && app.openThreats > 0}
                <span class="count">{app.number(app.openThreats)}</span>
              {:else if screen === "settings" && app.update}
                <span class="dot"></span>
                <span class="visually-hidden">{app.t.updateAvailable(app.update.version)}</span>
              {/if}
            </button>
          </li>
        {/each}
      </ul>
      <p class="version muted">{app.info.version}</p>
    </nav>

    <main>
      {#if app.screen === "scan"}
        <Scan />
      {:else if app.screen === "results"}
        <Results />
      {:else if app.screen === "quarantine"}
        <Quarantine />
      {:else if app.screen === "cleanup"}
        <Cleanup />
      {:else if app.screen === "protect"}
        <Protect />
      {:else if app.screen === "about"}
        <About />
      {:else}
        <Settings />
      {/if}
    </main>
  </div>
  <UpdateDialog />
{/if}

{#if activity.count > 0}
  <div class="activity" role="progressbar" aria-label={app.t.loading}></div>
{/if}
<Toasts />

<style>
  .frame {
    display: grid;
    grid-template-columns: 12.5rem minmax(0, 1fr);
    height: 100%;
  }

  nav {
    display: flex;
    flex-direction: column;
    gap: 1.5rem;
    padding: 1.25rem 0.75rem 1rem;
    background: color-mix(in srgb, var(--accent) 7%, var(--page));
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 0.625rem;
    padding-inline: 0.625rem;
    font-size: 1.125rem;
    font-weight: 700;
    font-stretch: 118%;
  }

  .mark {
    width: 1.625rem;
  }

  .tab {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    min-height: 2.5rem;
    padding: 0.375rem 0.625rem;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--text);
    font: inherit;
    font-weight: 500;
    text-align: start;
  }

  .tab:hover {
    background: color-mix(in srgb, var(--accent) 10%, transparent);
  }

  .tab[aria-current] {
    background: var(--selected);
    color: var(--accent-text);
    font-weight: 650;
  }

  .count {
    min-width: 1.375rem;
    padding-inline: 0.375rem;
    border-radius: 0.75rem;
    background: var(--danger);
    color: var(--surface);
    font-size: 0.8125rem;
    font-weight: 650;
    text-align: center;
  }

  .dot {
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
    background: var(--accent);
  }

  .version {
    margin-top: auto;
    padding-inline: 0.625rem;
    font-size: 0.8125rem;
  }

  main {
    display: flex;
    flex-direction: column;
    overflow-y: auto;
  }

  .activity {
    position: fixed;
    inset: 0 0 auto;
    z-index: 10;
    height: 3px;
    overflow: hidden;
    background: color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .activity::after {
    content: "";
    display: block;
    width: 35%;
    height: 100%;
    background: var(--accent);
    animation: pass 1.1s ease-in-out infinite;
  }

  @keyframes pass {
    from {
      transform: translateX(-100%);
    }
    to {
      transform: translateX(290%);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .activity::after {
      width: 100%;
      animation: none;
    }
  }
</style>
