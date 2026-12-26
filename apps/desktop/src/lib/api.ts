import { Channel, invoke, type InvokeArgs } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

import { activity } from "./activity.svelte.ts";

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
  scanAtLogin: boolean;
  closeToTray: boolean;
  minimizeToTray: boolean;
  realtime: boolean;
  blockSuspicious: boolean;
  installUpdates: boolean;
}

export interface AppInfo {
  version: string;
  canSelfUpdate: boolean;
  maxJobs: number;
  /** Some desktops do not tell when a window is minimized. */
  canMinimizeToTray: boolean;
  homepage: string;
  system: string;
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

/** A detection of real-time protection. */
export interface GuardRow extends Threat {
  /** Its item in quarantine, if it could be moved there. */
  item: string | null;
  problem: AppError | null;
  /** Running programs that were ended. */
  stopped: number;
}

export type GuardMessage =
  | { type: "state"; active: boolean }
  | { type: "caught"; rows: GuardRow[] }
  | { type: "trouble"; detail: string };

export interface Startup {
  info: AppInfo;
  settings: Settings;
  lastScan: ScanRecord | null;
  guard: { active: boolean; rows: GuardRow[]; trouble: string | null };
  update: UpdateInfo | null;
  /** This is the first start of a newer version. */
  updated: boolean;
  openPaths: WirePath[];
  /** The health check after signing in is due. */
  scanNow: boolean;
  /** Asked for in the tray menu before the window could listen. */
  quickScan: boolean;
  checkUpdate: boolean;
}

export type Page = "home" | "releases" | "issues" | "license";

/** Shows that something is going on until the answer arrives. */
const request = <T>(command: string, args?: InvokeArgs) =>
  activity.track(invoke<T>(command, args));

export const openPage = (page: Page) => request<void>("open_page", { page });
export const startup = () => invoke<Startup>("startup");
export const saveSettings = (settings: Settings) =>
  request<Settings>("save_settings", { settings });
export const pickPaths = (folders: boolean) => invoke<WirePath[]>("pick_paths", { folders });
export const cancelScan = () => invoke<void>("cancel_scan");
export const quarantineThreats = (ids: number[]) =>
  request<{ id: number; item: string | null; error: AppError | null }[]>("quarantine_threats", {
    ids,
  });
export const listQuarantine = () => request<QuarantineList>("list_quarantine");
/** Resolves to null when the user closes the folder dialog. */
export const restoreItem = (id: string, elsewhere: boolean) =>
  request<WirePath | null>("restore_item", { id, elsewhere });
export const deleteItems = (ids: string[]) => request<void>("delete_items", { ids });
export const findJunk = () => request<Junk[]>("find_junk");
export const cleanJunk = (categories: JunkCategory[]) =>
  request<Cleaned>("clean_junk", { categories });
export const listProtected = () => request<ProtectedItem[]>("list_protected");
export const protect = (folder: boolean) => request<ProtectedItem[]>("protect", { folder });
export const protectAgain = (path: WirePath) => request<ProtectedItem[]>("protect_again", { path });
export const unprotect = (path: WirePath) => request<ProtectedItem[]>("unprotect", { path });
export const checkUpdate = () => request<UpdateInfo | null>("check_update");

/** Scans and installations show their own progress. */
export function startScan(
  target: ScanTarget,
  atLogin: boolean,
  onUpdate: (update: ScanUpdate) => void,
) {
  const channel = new Channel<ScanUpdate>();
  channel.onmessage = onUpdate;
  return invoke<ScanRecord>("start_scan", { target, atLogin, onUpdate: channel });
}

export function installUpdate(onProgress: (percent: number | null) => void) {
  const channel = new Channel<number | null>();
  channel.onmessage = onProgress;
  return invoke<void>("install_update", { onProgress: channel });
}

/** Dropped on the window, or given when the app was started again. */
export const onOpenPaths = (handler: (paths: WirePath[]) => void) =>
  listen<WirePath[]>("open-paths", (event) => handler(event.payload));
export const onGuard = (handler: (message: GuardMessage) => void) =>
  listen<GuardMessage>("guard", (event) => handler(event.payload));
export const onUpdateFound = (handler: (update: UpdateInfo) => void) =>
  listen<UpdateInfo>("update-found", (event) => handler(event.payload));
export const onTray = (action: "scan" | "update", handler: () => void) =>
  listen(`tray-${action}`, handler);

export function toAppError(error: unknown): AppError {
  if (typeof error === "object" && error !== null && "code" in error) return error as AppError;
  return { code: "unknown", detail: String(error) };
}
