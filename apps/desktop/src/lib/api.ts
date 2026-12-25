import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

/** Paths that are not valid Unicode arrive as raw units and are sent back unchanged. */
export type WirePath = string | { bytes: number[] } | { wide: number[] };

export type Verdict = "clean" | "unscannable" | "suspicious" | "malicious";

export type IssueKind =
  | "access_denied"
  | "not_found"
  | "read_error"
  | "encrypted"
  | "corrupt"
  | "unsupported"
  | "limit_exceeded"
  | "timeout"
  | "worker_crashed";

export interface Settings {
  language: "en" | "id";
  theme: "system" | "light" | "dark";
  accent: string;
  textSize: number;
  jobs: number;
  exclusions: WirePath[];
  checkUpdates: boolean;
  launchAtLogin: boolean;
  startMinimized: boolean;
}

export interface AppInfo {
  version: string;
  canSelfUpdate: boolean;
  maxJobs: number;
}

export type ScanTarget =
  | { kind: "quick" }
  | { kind: "full" }
  | { kind: "custom"; paths: WirePath[] };

export interface Detection {
  rule: string;
  reason: string;
  member?: string;
}

export interface Threat {
  id: number;
  path: WirePath;
  verdict: Verdict;
  detections: Detection[];
}

/** A file in quarantine. */
export interface Item {
  id: string;
  path: WirePath;
  size: number;
  verdict: Verdict;
  detections: Detection[];
  quarantinedAt: number;
}

export interface QuarantineList {
  items: Item[];
  /** Records that could not be read. */
  damaged: number;
}

export type JunkCategory =
  | "temporary"
  | "thumbnails"
  | "browsers"
  | "crash_reports"
  | "app_caches"
  | "trash";

export interface Junk {
  category: JunkCategory;
  files: number;
  bytes: number;
  /** The largest folders in the category. */
  parts: { name: string; bytes: number }[];
}

export interface Cleaned {
  removed: { files: number; bytes: number };
  /** Files that could not be removed. */
  failed: number;
}

export interface ProtectedItem {
  path: WirePath;
  /** Unlocked means that something outside HexaWall removed the lock. */
  state: "locked" | "unlocked" | "missing";
}

export interface Unchecked {
  path: WirePath | null;
  issue: IssueKind;
  member?: string | null;
}

export type ScanUpdate =
  | { type: "progress"; files: number; threats: number; path: WirePath }
  | { type: "threat"; threat: Threat }
  | { type: "unchecked"; item: Unchecked };

export interface ScanRecord {
  finishedAt: number;
  kind: ScanTarget["kind"];
  files: number;
  threats: number;
  unchecked: number;
  cancelled: boolean;
  isolated: boolean;
  durationMs: number;
}

export interface UpdateInfo {
  version: string;
  notes: string | null;
}

export interface AppError {
  code: string;
  detail: string;
}

export interface Startup {
  info: AppInfo;
  settings: Settings;
  lastScan: ScanRecord | null;
  openPaths: WirePath[];
}

export const startup = () => invoke<Startup>("startup");
export const saveSettings = (settings: Settings) =>
  invoke<Settings>("save_settings", { settings });
export const pickPaths = (folders: boolean) => invoke<WirePath[]>("pick_paths", { folders });
export const cancelScan = () => invoke<void>("cancel_scan");
export const quarantineThreats = (ids: number[]) =>
  invoke<{ id: number; item: string | null; error: AppError | null }[]>("quarantine_threats", {
    ids,
  });
export const listQuarantine = () => invoke<QuarantineList>("list_quarantine");
/** Resolves to null when the user closes the folder dialog. */
export const restoreItem = (id: string, elsewhere: boolean) =>
  invoke<WirePath | null>("restore_item", { id, elsewhere });
export const deleteItems = (ids: string[]) => invoke<void>("delete_items", { ids });
export const findJunk = () => invoke<Junk[]>("find_junk");
export const cleanJunk = (categories: JunkCategory[]) =>
  invoke<Cleaned>("clean_junk", { categories });
export const listProtected = () => invoke<ProtectedItem[]>("list_protected");
export const protect = (folder: boolean) => invoke<ProtectedItem[]>("protect", { folder });
export const protectAgain = (path: WirePath) => invoke<ProtectedItem[]>("protect_again", { path });
export const unprotect = (path: WirePath) => invoke<ProtectedItem[]>("unprotect", { path });
export const checkUpdate = () => invoke<UpdateInfo | null>("check_update");

export function startScan(target: ScanTarget, onUpdate: (update: ScanUpdate) => void) {
  const channel = new Channel<ScanUpdate>();
  channel.onmessage = onUpdate;
  return invoke<ScanRecord>("start_scan", { target, onUpdate: channel });
}

export function installUpdate(onProgress: (percent: number | null) => void) {
  const channel = new Channel<number | null>();
  channel.onmessage = onProgress;
  return invoke<void>("install_update", { onProgress: channel });
}

export const onFilesDropped = (handler: (paths: WirePath[]) => void) =>
  listen<WirePath[]>("files-dropped", (event) => handler(event.payload));

export function toAppError(error: unknown): AppError {
  if (typeof error === "object" && error !== null && "code" in error) return error as AppError;
  return { code: "unknown", detail: String(error) };
}
