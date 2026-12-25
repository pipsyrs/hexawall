import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { parseChangelog } from "../src/lib/changelog.ts";
import { ACCENTS, accentTokens, BACKGROUNDS, contrast } from "../src/lib/color.ts";
import { displayPath, splitPath } from "../src/lib/path.ts";

const root = new URL("../../../", import.meta.url);
const read = (name: string) => readFileSync(new URL(name, root), "utf8");

test("every accent color stays readable in both themes", () => {
  const extremes = ["#ffffff", "#000000", "#ffff00", "#0000ff", "#808080"];
  for (const color of [...Object.values(ACCENTS), ...extremes]) {
    for (const theme of ["light", "dark"] as const) {
      const tokens = accentTokens(color, theme);
      assert.ok(contrast(tokens["--accent-fill"], "#ffffff") >= 4.5, `${color} fill`);
      assert.ok(contrast(tokens["--accent-text"], BACKGROUNDS[theme]) >= 4.5, `${color} ${theme}`);
      assert.ok(contrast(tokens["--accent"], BACKGROUNDS[theme]) >= 3, `${color} ${theme} mark`);
    }
  }
});

test("an invalid color falls back to the brand color", () => {
  assert.deepEqual(accentTokens("url(x)", "light"), accentTokens(ACCENTS.blue, "light"));
});

test("both changelogs describe the same releases, newest first", () => {
  const [en, id] = [read("CHANGELOG.md"), read("CHANGELOG.id.md")].map(parseChangelog);
  const shape = (releases: ReturnType<typeof parseChangelog> = []) =>
    releases.map((r) => [r.version, r.date, r.groups.map((g) => g.items.length)]);
  assert.deepEqual(shape(en), shape(id));
  assert.equal(en?.[0]?.version, read("VERSION").trim());
});

test("changelog items can span lines", () => {
  const [release] = parseChangelog("## 1.0.0 - 2026-01-02\n\n### New\n\n- one\n  more\n- two\n");
  assert.deepEqual(release?.groups, [{ title: "New", items: ["one more", "two"] }]);
});

test("paths reveal hidden characters and keep both system styles apart", () => {
  assert.deepEqual(splitPath("/tmp/x\u202efdp.exe"), {
    name: "x\\u{202e}fdp.exe",
    folder: "/tmp",
  });
  assert.deepEqual(splitPath("C:\\Users\\a.exe"), { name: "a.exe", folder: "C:\\Users" });
  assert.equal(splitPath("/tmp/a\\b").name, "a\\b");
  assert.equal(displayPath({ bytes: [47, 97, 255] }), "/a\ufffd");
  assert.equal(displayPath(null), "?");
});
