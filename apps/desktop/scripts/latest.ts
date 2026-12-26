// Writes latest.json, the file installed copies read to find updates.
// Usage: node scripts/latest.ts <folder with release files>
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const DOWNLOADS = "https://github.com/pipsyrs/hexawall/releases/download";

/** Which signed file updates which kind of installation. Every release has these. */
const REQUIRED: Record<string, RegExp> = {
  "linux-x86_64-deb": /_amd64\.deb$/,
  "linux-x86_64-rpm": /\.x86_64\.rpm$/,
  "windows-x86_64": /-setup\.exe$/,
};

/** GitHub often has no free machine for these, so they may follow later, but only together. */
const MACOS: Record<string, RegExp> = {
  "darwin-x86_64": /macos-x64\.app\.tar\.gz$/,
  "darwin-aarch64": /macos-arm64\.app\.tar\.gz$/,
};

export function releaseNotes(changelog: string, version: string): string {
  const lines = changelog.split("\n");
  const start = lines.findIndex((line) => line.startsWith(`## ${version} `));
  if (start < 0) throw new Error(`CHANGELOG.md has no entry for ${version}`);
  const length = lines.slice(start + 1).findIndex((line) => line.startsWith("## "));
  return lines
    .slice(start + 1, length < 0 ? undefined : start + 1 + length)
    .join("\n")
    .trim();
}

export function latest(folder: string, tag: string, changelog: string) {
  const files = readdirSync(folder);
  const hasMacos = Object.values(MACOS).some((pattern) => files.some((name) => pattern.test(name)));
  const expected = { ...REQUIRED, ...(hasMacos ? MACOS : {}) };
  const platforms = Object.fromEntries(
    Object.entries(expected).map(([platform, pattern]) => {
      const [file, ...others] = files.filter((name) => pattern.test(name));
      if (!file || others.length > 0) throw new Error(`need exactly one file for ${platform}`);
      const signature = readFileSync(join(folder, `${file}.sig`), "utf8").trim();
      return [platform, { signature, url: `${DOWNLOADS}/${tag}/${encodeURIComponent(file)}` }];
    }),
  );
  return {
    version: tag.replace(/^\D+/, ""),
    notes: releaseNotes(changelog, tag),
    pub_date: new Date().toISOString(),
    platforms,
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const folder = process.argv[2];
  if (!folder) throw new Error("usage: node scripts/latest.ts <folder>");
  const root = new URL("../../../", import.meta.url);
  const read = (name: string) => readFileSync(new URL(name, root), "utf8");
  const manifest = latest(folder, read("VERSION").trim(), read("CHANGELOG.md"));
  writeFileSync(join(folder, "latest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  if (!Object.keys(MACOS).every((platform) => platform in manifest.platforms)) {
    console.log("::warning::The packages for macOS are missing. Re-run the failed jobs to add them.");
  }
}
