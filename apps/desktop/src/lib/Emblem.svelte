<script lang="ts">
  /** The HexaWall mark: four walls around a core. While scanning they light up inward. */
  let { mode = "idle" }: { mode?: "idle" | "running" | "threat" } = $props();
</script>

<svg class={mode} viewBox="246 126 1440 1680" aria-hidden="true">
  <path
    class="wall one"
    fill-rule="evenodd"
    d="M966 159 1132 255 1118 329 1424 508 1481 461 1650 558V755L1579 777V1154L1650 1177V1373L1481 1471 1424 1423 1118 1602 1132 1675 966 1773 801 1675 814 1602 508 1423 451 1471 283 1373V1177L353 1154V777L283 755V558L451 461 508 508 814 329 801 255ZM966 328 428 642V1289L966 1605 1505 1289V642Z"
  />
  <path
    class="wall two"
    fill-rule="evenodd"
    d="M966 405 1438 680V1251L966 1526 495 1251V680ZM966 491 570 724V900C570 1105 655 1270 790 1340L966 1440 1143 1340C1278 1270 1363 1105 1363 900V724Z"
  />
  <path
    class="wall three"
    fill-rule="evenodd"
    d="M966 570 1296 763V890C1296 1065 1225 1215 1105 1282L966 1362 827 1282C707 1215 637 1065 637 890V763ZM966 656 711 806V900C711 1045 770 1160 868 1218L966 1275 1064 1218C1162 1160 1221 1045 1221 900V806Z"
  />
  <path
    class="wall core"
    d="M966 735 1155 845V900C1155 1015 1112 1105 1040 1153L966 1196 892 1153C820 1105 778 1015 778 900V845Z"
  />
</svg>

<style>
  svg {
    display: block;
    width: 100%;
    fill: var(--accent);
  }

  .threat .core {
    fill: var(--danger);
  }

  .running .wall {
    animation: sweep 2.4s ease-in-out infinite;
  }

  .running .two {
    animation-delay: 0.25s;
  }

  .running .three {
    animation-delay: 0.5s;
  }

  .running .core {
    animation-delay: 0.75s;
  }

  @keyframes sweep {
    0%,
    55%,
    100% {
      opacity: 0.28;
    }
    20% {
      opacity: 1;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .running .wall {
      animation: none;
    }
  }
</style>
