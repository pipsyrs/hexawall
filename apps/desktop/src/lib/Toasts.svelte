<script lang="ts">
  import { app } from "./state.svelte.ts";
  import { toasts } from "./toasts.svelte.ts";
</script>

<div class="toasts" aria-live="polite">
  {#each toasts.list as toast (toast.id)}
    <div class={["toast", toast.kind]} role={toast.kind === "error" ? "alert" : "status"}>
      <div class="text">
        <p>{toast.text}</p>
        {#if toast.detail}
          <p class="detail muted selectable">{toast.detail}</p>
        {/if}
      </div>
      {#if toast.action}
        {@const action = toast.action}
        <button
          class="button"
          onclick={() => {
            action.run();
            toasts.close(toast.id);
          }}>{action.label}</button
        >
      {/if}
      <button class="close" aria-label={app.t.close} onclick={() => toasts.close(toast.id)}>
        <svg viewBox="0 0 12 12" aria-hidden="true"><path d="M2 2l8 8M10 2l-8 8" /></svg>
      </button>
    </div>
  {/each}
</div>

<style>
  .toasts {
    position: fixed;
    right: 1.25rem;
    bottom: 1.25rem;
    z-index: 10;
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    width: min(24rem, calc(100vw - 2.5rem));
    pointer-events: none;
  }

  .toast {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    padding: 0.75rem 0.5rem 0.75rem 0.875rem;
    border: 1px solid var(--line);
    border-inline-start: 4px solid var(--accent);
    border-radius: 5px;
    background: var(--surface);
    box-shadow: 0 4px 16px rgb(0 0 0 / 18%);
    pointer-events: auto;
    animation: arrive 0.18s ease-out;
  }

  .toast.error {
    border-inline-start-color: var(--danger);
  }

  .text {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .detail {
    font-size: 0.8125rem;
  }

  .close {
    flex: none;
    width: 2rem;
    height: 2rem;
    padding: 0.625rem;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--muted);
  }

  .close:hover {
    background: var(--sunken);
    color: var(--text);
  }

  .close svg {
    display: block;
    fill: none;
    stroke: currentcolor;
    stroke-width: 1.75;
    stroke-linecap: round;
  }

  @keyframes arrive {
    from {
      opacity: 0;
      transform: translateY(0.5rem);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .toast {
      animation: none;
    }
  }
</style>
