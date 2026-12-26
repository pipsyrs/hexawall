export interface Release {
  version: string;
  date: string;
  groups: { title: string; items: string[] }[];
}

/** Reads the small part of Markdown used by CHANGELOG.md. Output is shown as plain text. */
export function parseChangelog(markdown: string): Release[] {
  const releases: Release[] = [];
  let continuing = false;
  for (const line of markdown.replaceAll("`", "").split(/\r?\n/)) {
    const release = releases.at(-1);
    const group = release?.groups.at(-1);
    const heading = /^## \[?([^\]\s]+)\]?(?: - (\S+))?$/.exec(line);
    if (heading) {
      releases.push({ version: heading[1] ?? "", date: heading[2] ?? "", groups: [] });
    } else if (line.startsWith("### ")) {
      release?.groups.push({ title: line.slice(4).trim(), items: [] });
    } else if (line.startsWith("- ")) {
      group?.items.push(line.slice(2).trim());
      continuing = true;
      continue;
    } else if (continuing && /^\s+\S/.test(line) && group) {
      group.items.push(`${group.items.pop() ?? ""} ${line.trim()}`);
      continue;
    }
    continuing = false;
  }
  return releases;
}

/** Notes come from the release file, so they are read the same way and shown as plain text. */
export const parseNotes = (notes: string | null) =>
  parseChangelog(`## new\n${notes ?? ""}`)[0]?.groups ?? [];
