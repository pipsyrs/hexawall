<script lang="ts">
  /** Shown next to the words that say what is going on. */
</script>

<span class="spinner" aria-hidden="true"></span>

<style>
  .spinner {
    display: inline-block;
    width: 1em;
    height: 1em;
    margin-inline-end: 0.5em;
    border: 2px solid color-mix(in srgb, currentcolor 28%, transparent);
    border-top-color: currentcolor;
    border-radius: 50%;
    vertical-align: -0.125em;
    animation: turn 0.7s linear infinite;
  }

  @keyframes turn {
    to {
      transform: rotate(1turn);
    }
  }

  /* Still visible that something is going on, but without the turning. */
  @media (prefers-reduced-motion: reduce) {
    .spinner {
      animation: fade 1.6s ease-in-out infinite alternate;
    }

    @keyframes fade {
      to {
        opacity: 0.35;
      }
    }
  }
</style>
