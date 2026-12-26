<script lang="ts">
  import type { Settings } from "../lib/api.ts";
  import { ACCENTS } from "../lib/color.ts";
  import { displayPath } from "../lib/path.ts";
  import { app, DEFAULT_SETTINGS } from "../lib/state.svelte.ts";
  import Updates from "../lib/Updates.svelte";

  const t = $derived(app.t);
  const settings = $derived(app.settings);
  const accents = Object.entries(ACCENTS) as [keyof typeof ACCENTS, string][];
  const isCustom = $derived(!accents.some(([, color]) => color === settings.accent));
  const jobChoices = $derived([1, 2, 4, 8, 16].filter((n) => n <= app.info.maxJobs));
  const percent = (value: number) =>
    new Intl.NumberFormat(settings.language, { style: "percent" }).format(value / 100);

  let confirmingReset = $state(false);
  let updates = $state<HTMLElement>();

  function reset() {
    confirmingReset = false;
    void app.change({ ...DEFAULT_SETTINGS, language: settings.language });
  }

  const themes = $derived<[Settings["theme"], string][]>([
    ["system", t.themeSystem],
    ["light", t.themeLight],
    ["dark", t.themeDark],
  ]);
</script>

{#snippet toggle(
  name:
    | "launchAtLogin"
    | "startMinimized"
    | "scanAtLogin"
    | "closeToTray"
    | "minimizeToTray"
    | "realtime"
    | "blockSuspicious"
    | "checkUpdates"
    | "installUpdates",
  label: string,
  help: string,
  disabled = false,
)}
  <label class={["row", { disabled }]}>
    <span>
      {label}
      <span class="help muted">{help}</span>
    </span>
    <input
      type="checkbox"
      {disabled}
      checked={settings[name]}
      onchange={(e) => app.change({ [name]: e.currentTarget.checked })}
    />
  </label>
{/snippet}

<div class="screen">
  <h1>{t.settingsTitle}</h1>

  {#if app.update}
    <button class="button notice" onclick={() => updates?.scrollIntoView()}>
      {t.updateAvailable(app.update.version)}
    </button>
  {/if}

  <section>
    <h2>{t.appearance}</h2>

    <div class="row">
      <label for="language">{t.language}</label>
      <select
        id="language"
        value={settings.language}
        onchange={(e) => app.change({ language: e.currentTarget.value as Settings["language"] })}
      >
        <option value="en">English</option>
        <option value="id">Bahasa Indonesia</option>
      </select>
    </div>

    <div class="row" role="radiogroup" aria-labelledby="theme-label">
      <span id="theme-label">{t.theme}</span>
      <div class="segments">
        {#each themes as [value, label] (value)}
          <label>
            <input
              type="radio"
              name="theme"
              {value}
              checked={settings.theme === value}
              onchange={() => app.change({ theme: value })}
            />
            <span>{label}</span>
          </label>
        {/each}
      </div>
    </div>

    <div class="row" role="radiogroup" aria-labelledby="accent-label">
      <span id="accent-label">{t.accent}</span>
      <div class="swatches">
        {#each accents as [name, color] (name)}
          <label title={t.accentNames[name]}>
            <input
              type="radio"
              name="accent"
              value={color}
              checked={settings.accent === color}
              onchange={() => app.change({ accent: color })}
            />
            <span class="swatch" style:background={color}></span>
            <span class="visually-hidden">{t.accentNames[name]}</span>
          </label>
        {/each}
        <label class={["custom", { chosen: isCustom }]}>
          <input
            type="color"
            value={settings.accent}
            onchange={(e) => app.change({ accent: e.currentTarget.value.toLowerCase() })}
          />
          {t.accentCustom}
        </label>
      </div>
    </div>

    <div class="row">
      <label for="text-size">{t.textSize}</label>
      <select
        id="text-size"
        value={settings.textSize}
        onchange={(e) => app.change({ textSize: Number(e.currentTarget.value) })}
      >
        {#each [90, 100, 115, 130] as size (size)}
          <option value={size}>{percent(size)}</option>
        {/each}
      </select>
    </div>
  </section>

  <section>
    <h2>{t.guardTitle}</h2>
    {@render toggle("realtime", t.realtime, t.realtimeHelp)}
    {@render toggle(
      "blockSuspicious",
      t.blockSuspicious,
      t.blockSuspiciousHelp,
      !settings.realtime,
    )}
  </section>

  <section>
    <h2>{t.scanning}</h2>

    <div class="row">
      <div>
        <label for="jobs">{t.jobs}</label>
        <p class="help muted">{t.jobsHelp}</p>
      </div>
      <select
        id="jobs"
        value={settings.jobs}
        onchange={(e) => app.change({ jobs: Number(e.currentTarget.value) })}
      >
        <option value={0}>{t.jobsAuto}</option>
        {#each jobChoices as count (count)}
          <option value={count}>{count}</option>
        {/each}
      </select>
    </div>

    <div class="stack">
      <h3>{t.exclusions}</h3>
      <p class="help muted">{t.exclusionsHelp}</p>
      {#if settings.exclusions.length === 0}
        <p>{t.exclusionsEmpty}</p>
      {:else}
        <ul>
          {#each settings.exclusions as path, index (index)}
            <li>
              <span class="selectable">{displayPath(path)}</span>
              <button
                class="button"
                aria-label={t.removeItem(displayPath(path))}
                onclick={() =>
                  app.change({ exclusions: settings.exclusions.filter((_, i) => i !== index) })}
              >
                {t.remove}
              </button>
            </li>
          {/each}
        </ul>
      {/if}
      <div class="buttons">
        <button class="button" onclick={() => app.exclude(true)}>{t.addFolder}</button>
        <button class="button" onclick={() => app.exclude(false)}>{t.addFile}</button>
      </div>
    </div>
  </section>

  <section>
    <h2>{t.startup}</h2>
    {@render toggle("launchAtLogin", t.launchAtLogin, t.launchAtLoginHelp)}
    {@render toggle(
      "startMinimized",
      t.startMinimized,
      t.startMinimizedHelp,
      !settings.launchAtLogin,
    )}
    {@render toggle(
      "scanAtLogin",
      t.scanAtLogin,
      t.scanAtLoginHelp,
      !settings.launchAtLogin,
    )}
  </section>

  <section>
    <h2>{t.background}</h2>
    {@render toggle("closeToTray", t.closeToTray, t.closeToTrayHelp)}
    {@render toggle(
      "minimizeToTray",
      t.minimizeToTray,
      app.info.canMinimizeToTray ? t.minimizeToTrayHelp : t.minimizeToTrayUnknown,
      !app.info.canMinimizeToTray,
    )}
  </section>

  <section bind:this={updates}>
    <h2>{t.updatesTitle}</h2>
    {@render toggle("checkUpdates", t.checkUpdates, t.checkUpdatesHelp)}
    {@render toggle(
      "installUpdates",
      t.installUpdates,
      t.installUpdatesHelp,
      !settings.checkUpdates || !app.info.canSelfUpdate,
    )}
    <Updates />
  </section>

  <div class="buttons">
    {#if confirmingReset}
      <p>{t.resetConfirm}</p>
      <button class="button primary" onclick={reset}>{t.resetYes}</button>
      <button class="button" onclick={() => (confirmingReset = false)}>{t.resetNo}</button>
    {:else}
      <button class="button" onclick={() => (confirmingReset = true)}>{t.reset}</button>
    {/if}
  </div>
</div>

<style>
  section {
    display: flex;
    flex-direction: column;
  }

  section h2 {
    padding-bottom: 0.5rem;
  }

  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 2rem;
    min-width: 0;
    margin: 0;
    padding: 0.75rem 0;
    border: 0;
    border-top: 1px solid var(--line);
  }

  .row.disabled {
    opacity: 0.55;
  }

  .notice {
    align-self: flex-start;
    border-color: var(--accent);
  }

  h3 {
    font-size: inherit;
    font-weight: inherit;
  }

  .help {
    display: block;
    font-size: 0.8125rem;
  }

  .stack {
    display: flex;
    flex-direction: column;
    gap: 0.625rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--line);
  }

  .stack li {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding-block: 0.25rem;
    overflow-wrap: anywhere;
  }

  .buttons {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
  }

  /* Each system draws its own select, so the look is reset and the arrow drawn here. */
  select {
    flex: none;
    width: 11rem;
    min-height: 2.375rem;
    padding: 0.25rem 2rem 0.25rem 0.75rem;
    border: 1px solid var(--line);
    border-radius: 5px;
    appearance: none;
    background:
      linear-gradient(45deg, transparent 50%, currentcolor 50%) right 1.0625rem center / 0.3125rem
        0.3125rem no-repeat,
      linear-gradient(-45deg, transparent 50%, currentcolor 50%) right 0.75rem center / 0.3125rem
        0.3125rem no-repeat,
      var(--surface);
    color: var(--text);
    font: inherit;
  }

  input[type="checkbox"] {
    flex: none;
    width: 1.25rem;
    height: 1.25rem;
    accent-color: var(--accent-fill);
  }

  .segments {
    display: flex;
    border: 1px solid var(--line);
    border-radius: 5px;
  }

  .segments input,
  .swatches input[type="radio"] {
    position: absolute;
    opacity: 0;
  }

  .segments span {
    display: block;
    padding: 0.4375rem 0.875rem;
    border-radius: 4px;
  }

  .segments input:checked + span {
    background: var(--accent-fill);
    color: #ffffff;
  }

  .swatches {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: 0.5rem;
  }

  .swatch {
    display: block;
    width: 1.75rem;
    height: 1.75rem;
    border: 3px solid var(--surface);
    border-radius: 50%;
  }

  .swatches input:checked + .swatch {
    box-shadow: 0 0 0 2px var(--text);
  }

  .segments input:focus-visible + span,
  .swatches input:focus-visible + .swatch {
    outline: 2px solid var(--accent-text);
    outline-offset: 3px;
  }

  .custom {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-inline-start: 0.5rem;
  }

  .custom.chosen {
    font-weight: 650;
  }

  .custom input {
    width: 2.5rem;
    height: 1.875rem;
    padding: 2px;
    border: 1px solid var(--line);
    border-radius: 5px;
    background: var(--surface);
  }
</style>
