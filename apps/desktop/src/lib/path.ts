import type { WirePath } from "./api.ts";

/** Hidden characters are shown as codes so a file name cannot disguise itself. */
const HIDDEN = /[\p{Cc}\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/gu;

export const revealHidden = (text: string) =>
  text.replace(HIDDEN, (c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`);

function toText(path: WirePath | null): string {
  if (path === null) return "?";
  if (typeof path === "string") return path;
  return "bytes" in path
    ? new TextDecoder().decode(new Uint8Array(path.bytes))
    : String.fromCharCode(...path.wide);
}

export const displayPath = (path: WirePath | null) => revealHidden(toText(path));

/** Splits before revealing, because the codes themselves contain a backslash. */
export function splitPath(path: WirePath | null): { name: string; folder: string } {
  const text = toText(path);
  const isWindows = /^([a-z]:|\\)/i.test(text);
  const at = Math.max(text.lastIndexOf("/"), isWindows ? text.lastIndexOf("\\") : -1);
  return {
    name: revealHidden(text.slice(at + 1) || text),
    folder: revealHidden(text.slice(0, Math.max(at, 0))),
  };
}
