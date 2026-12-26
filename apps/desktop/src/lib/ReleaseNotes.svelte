<script lang="ts">
  let { groups }: { groups: { title: string; items: string[] }[] } = $props();
</script>

{#each groups as group (group.title)}
  <h3>{group.title}</h3>
  <ul>
    {#each group.items as item, index (index)}
      <li>{item}</li>
    {/each}
  </ul>
{/each}

<style>
  h3 {
    margin-top: 0.5rem;
    font-size: 0.9375rem;
    font-weight: 650;
  }

  ul {
    padding-inline-start: 1.125rem;
    list-style: disc;
  }

  li {
    max-width: 68ch;
    margin-top: 0.25rem;
  }
</style>
