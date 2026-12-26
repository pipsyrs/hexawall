import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { latest, releaseNotes } from "../scripts/latest.ts";

const CHANGELOG = "# Changelog\n\n## beta-0.2.0 - 2027-01-01\n\n### New\n\n- two\n\n## beta-0.1.0 - 2026-12-25\n\n- one\n";
const FILES = [
  "HexaWall_0.2.0_amd64.deb",
  "HexaWall_0.2.0_arm64.deb",
  "HexaWall-0.2.0-1.x86_64.rpm",
  "HexaWall-0.2.0-1.aarch64.rpm",
  "HexaWall_0.2.0_x64-setup.exe",
  "HexaWall-macos-universal.app.tar.gz",
];

test("notes contain only the requested release", () => {
  assert.equal(releaseNotes(CHANGELOG, "beta-0.2.0"), "### New\n\n- two");
  assert.throws(() => releaseNotes(CHANGELOG, "beta-0.3.0"));
});

test("the manifest lists every platform and refuses an incomplete release", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "hexawall-"));
  t.after(() => rmSync(folder, { recursive: true }));
  for (const file of FILES) {
    writeFileSync(join(folder, file), "");
    writeFileSync(join(folder, `${file}.sig`), `signature of ${file}\n`);
  }
  const manifest = latest(folder, "beta-0.2.0", CHANGELOG);
  assert.equal(manifest.version, "0.2.0");
  assert.equal(Object.keys(manifest.platforms).length, 7);
  assert.deepEqual(manifest.platforms["windows-x86_64"], {
    signature: "signature of HexaWall_0.2.0_x64-setup.exe",
    url: "https://github.com/pipsyrs/hexawall/releases/download/beta-0.2.0/HexaWall_0.2.0_x64-setup.exe",
  });
  assert.deepEqual(manifest.platforms["darwin-x86_64"], manifest.platforms["darwin-aarch64"]);
  rmSync(join(folder, FILES[0] ?? ""));
  assert.throws(() => latest(folder, "beta-0.2.0", CHANGELOG), /linux-x86_64-deb/);
});
