<script lang="ts">
  import Emblem from "../lib/Emblem.svelte";
  import { displayPath } from "../lib/path.ts";
  import Spinner from "../lib/Spinner.svelte";
  import { app } from "../lib/state.svelte.ts";

  const t = $derived(app.t);
  const last = $derived(app.lastScan);
  const remaining = $derived((last?.threats ?? 0) - app.movedThreats);
  const foundThreats = $derived(
    app.phase === "running" ? app.progress.threats > 0 : app.phase === "done" && remaining > 0,
  );

  function duration(ms: number): string {
    const total = Math.round(ms / 1000);
    const unit = (value: number, name: "second" | "minute") =>
      new Intl.NumberFormat(app.settings.language, {
        style: "unit",
        unit: name,
        unitDisplay: "long",
      }).format(value);
    const seconds = unit(total % 60, "second");
    return total < 60 ? seconds : `${unit(Math.floor(total / 60), "minute")} ${seconds}`;
  }

  const headline = $derived.by(() => {
    if (app.phase === "running") return t.runningTitle;
    if (app.phase === "idle" || !last) return t.readyTitle;
    if (last.threats > 0 && remaining === 0) {
      return t.doneMoved(last.threats, app.number(last.threats));
    }
    if (last.threats > 0) return t.doneThreats(last.threats, app.number(last.threats));
    return last.cancelled ? t.doneStopped : t.doneClean;
  });
</script>

<section>
  <div class="stage">
    <div class="emblem">
      <Emblem mode={foundThreats ? "threat" : app.phase === "running" ? "running" : "idle"} />
    </div>

    <div class="words">
      <h1 aria-live="polite">{headline}</h1>

      {#if app.phase === "running"}
        <p class="figures">
          {t.filesChecked(app.progress.files, app.number(app.progress.files))}
          {#if app.progress.threats > 0}
            <strong>{t.threatsSoFar(app.progress.threats, app.number(app.progress.threats))}</strong>
          {/if}
        </p>
        <p class="current muted">
          {app.progress.path === null ? "" : displayPath(app.progress.path)}
        </p>
        <div class="actions">
          <button class="button large" disabled={app.stopping} onclick={() => app.stopScan()}>
            {#if app.stopping}<Spinner />{t.stopping}{:else}{t.stopScan}{/if}
          </button>
        </div>
      {:else if app.phase === "done" && last}
        <div>
          <p>
            {last.files === 0 && !last.cancelled && last.unchecked === 0
              ? t.nothingToScan
              : t.doneSummary(last.files, app.number(last.files), duration(last.durationMs))}
          </p>
          {#if last.unchecked > 0}
            <p class="muted">{t.doneUnchecked(last.unchecked, app.number(last.unchecked))}</p>
          {/if}
          {#if !last.isolated}
            <p class="muted">{t.notIsolated}</p>
          {/if}
        </div>
        <div class="actions">
          {#if last.threats > 0 || last.unchecked > 0}
            <button
              class={["button large", { primary: remaining > 0 }]}
              onclick={() => (app.screen = "results")}>{t.seeResults}</button
            >
          {/if}
          <button
            class={["button large", { primary: remaining === 0 }]}
            onclick={() => (app.phase = "idle")}>{t.newScan}</button
          >
        </div>
      {:else}
        <p class="muted">
          {last
            ? t.lastScan(app.dateTime(last.finishedAt), last.files, app.number(last.files))
            : t.readyNever}
        </p>
        <div class="actions">
          <button class="button primary large" onclick={() => app.scan({ kind: "quick" })}>
            {t.quickScan}
          </button>
        </div>
        <div class="actions">
          <button class="button" onclick={() => app.scan({ kind: "full" })}>{t.fullScan}</button>
          <button class="button" onclick={() => app.pickAndScan(true)}>{t.scanFolder}</button>
          <button class="button" onclick={() => app.pickAndScan(false)}>{t.scanFiles}</button>
        </div>
        <p class="hint muted">{t.dropHint}</p>
      {/if}
    </div>
  </div>
  <div class={["guard", { problem: !app.guardActive || app.guardTrouble !== null }]}>
    <p role="status">
      {#if app.guardTrouble !== null}
        {t.guardTrouble}
      {:else}
        {app.guardActive ? t.guardOn : t.guardOff}
      {/if}
    </p>
    {#if !app.settings.realtime}
      <button class="button" onclick={() => app.change({ realtime: true })}>
        {t.guardTurnOn}
      </button>
    {/if}
  </div>
  <p class="notice">{t.betaNotice}</p>
</section>

<style>
  section {
    display: flex;
    flex: 1;
    flex-direction: column;
    container-type: inline-size;
  }

  .stage {
    display: grid;
    flex: 1;
    grid-template-columns: clamp(9rem, 27vw, 17rem) minmax(0, 28rem);
    align-items: center;
    gap: clamp(1.5rem, 5vw, 3.5rem);
    padding: 2rem 2.5rem;
  }

  .words {
    display: flex;
    flex-direction: column;
    gap: 1rem;
    min-width: 0;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .figures {
    font-size: 1.0625rem;
    font-variant-numeric: tabular-nums;
  }

  .figures strong {
    margin-inline-start: 0.75rem;
    color: var(--danger);
  }

  /* A fixed height keeps the button still while paths of any length pass by. */
  .current {
    height: 3em;
    overflow: hidden;
    font-size: 0.8125rem;
    overflow-wrap: anywhere;
  }

  @container (max-width: 36rem) {
    .stage {
      grid-template-columns: minmax(0, 1fr);
      align-content: center;
      gap: 1.25rem;
    }

    .emblem {
      width: 6.5rem;
    }
  }

  .hint {
    font-size: 0.8125rem;
  }

  .guard {
    display: flex;
    align-items: center;
    gap: 1rem;
    padding: 0.75rem 2.5rem;
    border-top: 1px solid var(--line);
  }

  .guard p::before {
    content: "";
    display: inline-block;
    width: 0.625rem;
    height: 0.625rem;
    margin-inline-end: 0.625rem;
    border-radius: 50%;
    background: var(--accent);
  }

  .guard.problem p::before {
    background: var(--danger);
  }

  .notice {
    padding: 0.875rem 2.5rem;
    background: color-mix(in srgb, var(--warning) 11%, var(--surface));
    font-size: 0.875rem;
  }
</style>
