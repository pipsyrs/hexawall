// Writes latest.json, the file installed copies read to find updates.
// Usage: node scripts/latest.ts <folder with release files>
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const DOWNLOADS = "https://github.com/pipsyrs/hexawall/releases/download";

/** Which signed file updates which kind of installation. Both kinds of Mac share one. */
const PLATFORMS: Record<string, RegExp> = {
  "linux-x86_64-deb": /_amd64\.deb$/,
  "linux-x86_64-rpm": /\.x86_64\.rpm$/,
  "linux-aarch64-deb": /_arm64\.deb$/,
  "linux-aarch64-rpm": /\.aarch64\.rpm$/,
  "windows-x86_64": /-setup\.exe$/,
  "darwin-x86_64": /macos-universal\.app\.tar\.gz$/,
  "darwin-aarch64": /macos-universal\.app\.tar\.gz$/,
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
  const platforms = Object.fromEntries(
    Object.entries(PLATFORMS).map(([platform, pattern]) => {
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
}
