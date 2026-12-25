<script lang="ts">
  import type { Snippet } from "svelte";

  import type { Detection, Verdict, WirePath } from "./api.ts";
  import { revealHidden, splitPath } from "./path.ts";
  import { app } from "./state.svelte.ts";

  /** A detected file with the reasons, and the actions given as children. */
  let {
    path,
    verdict,
    detections,
    children,
  }: { path: WirePath; verdict: Verdict; detections: Detection[]; children: Snippet } = $props();

  const t = $derived(app.t);
  const file = $derived(splitPath(path));
</script>

<li class={verdict}>
  <div class="title">
    <h2 class="selectable">{file.name}</h2>
    <span class="verdict">{verdict === "malicious" ? t.malicious : t.suspicious}</span>
  </div>
  <p class="small muted selectable">{file.folder}</p>
  {#each detections as found, position (position)}
    <p class="reason">{t.rules[found.rule] ?? found.reason}</p>
    {#if found.member}
      <p class="small muted selectable">{t.insideArchive(revealHidden(found.member))}</p>
    {/if}
  {/each}
  <div class="actions">{@render children()}</div>
</li>

<style>
  li {
    padding-inline-start: 1rem;
    border-inline-start: 4px solid var(--warning);
  }

  li.malicious {
    border-color: var(--danger);
  }

  .title {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 1rem;
  }

  h2,
  .small {
    overflow-wrap: anywhere;
  }

  .small {
    font-size: 0.8125rem;
  }

  .verdict {
    flex: none;
    color: var(--warning);
    font-weight: 650;
  }

  .malicious .verdict {
    color: var(--danger);
  }

  .reason {
    margin-top: 0.375rem;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
    margin-top: 0.625rem;
  }
</style>
