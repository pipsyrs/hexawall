import * as api from "./api.ts";
import { accentTokens } from "./color.ts";
import { dictionaries } from "./i18n/index.ts";
import { type Toast, toasts } from "./toasts.svelte.ts";

export type Screen =
  | "scan"
  | "results"
  | "quarantine"
  | "cleanup"
  | "protect"
  | "settings"
  | "about";

export type ThreatRow = api.Threat & {
  moving?: boolean;
  /** Its item in quarantine, once moved. */
  item?: string | null;
  /** Running programs that real-time protection ended. */
  stopped?: number;
  problem?: api.AppError | null;
};

/** Matches the defaults in settings.rs. */
export const DEFAULT_SETTINGS: api.Settings = {
  language: "en",
  theme: "system",
  accent: "#228cfa",
  textSize: 100,
  jobs: 0,
  exclusions: [],
  checkUpdates: true,
  launchAtLogin: false,
  startMinimized: true,
  scanAtLogin: true,
  closeToTray: true,
  minimizeToTray: false,
  realtime: true,
  blockSuspicious: false,
  installUpdates: false,
};

const LIST_LIMIT = 1000;
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

class AppState {
  screen = $state<Screen>("scan");
  info = $state<api.AppInfo>({
    version: "",
    canSelfUpdate: false,
    maxJobs: 1,
    canMinimizeToTray: true,
    homepage: "",
    system: "",
  });
  settings = $state.raw<api.Settings>(DEFAULT_SETTINGS);
  /** The settings that are really in effect. */
  private saved = DEFAULT_SETTINGS;
  private saving: Promise<unknown> = Promise.resolve();

  phase = $state<"idle" | "running" | "done">("idle");
  stopping = $state(false);
  progress = $state<{ files: number; threats: number; path: api.WirePath | null }>({
    files: 0,
    threats: 0,
    path: null,
  });
  lastScan = $state<api.ScanRecord | null>(null);
  /** False until a scan finishes in this session, since findings are not stored. */
  hasResults = $state(false);
  threats = $state<ThreatRow[]>([]);
  unchecked = $state<api.Unchecked[]>([]);

  /** What real-time protection found, newest first. A new scan does not replace it. */
  guarded = $state<ThreatRow[]>([]);
  guardActive = $state(false);
  guardTrouble = $state<string | null>(null);

  quarantine = $state<api.QuarantineList>({ items: [], damaged: 0 });

  update = $state<api.UpdateInfo | null>(null);
  updatePhase = $state<"idle" | "checking" | "installing">("idle");
  updatePercent = $state<number | null>(null);
  /** Whether the dialog about the update is open. */
  askingUpdate = $state(false);
  private installAfterScan = false;

  private systemDark = $state(systemDark.matches);

  movedThreats = $derived(this.threats.filter((threat) => threat.item).length);
  openThreats = $derived(
    [...this.threats, ...this.guarded].filter((threat) => !threat.item).length,
  );

  t = $derived(dictionaries[this.settings.language]);
  theme = $derived<"light" | "dark">(
    this.settings.theme === "system" ? (this.systemDark ? "dark" : "light") : this.settings.theme,
  );

  constructor() {
    systemDark.addEventListener("change", (event) => (this.systemDark = event.matches));
  }

  number = (value: number) => new Intl.NumberFormat(this.settings.language).format(value);

  dateTime = (time: number) =>
    new Intl.DateTimeFormat(this.settings.language, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(time);

  fileSize(bytes: number): string {
    const units = ["byte", "kilobyte", "megabyte", "gigabyte"];
    const step = Math.min(Math.floor(Math.log2(Math.max(bytes, 1)) / 10), units.length - 1);
    return new Intl.NumberFormat(this.settings.language, {
      style: "unit",
      unit: units[step],
      unitDisplay: step === 0 ? "long" : "short",
      maximumFractionDigits: 1,
    }).format(bytes / 1024 ** step);
  }

  async start() {
    // Listening comes first, so that nothing is lost between the answer and now.
    await Promise.all([
      api.onOpenPaths((paths) => {
        if (paths.length > 0) void this.scan({ kind: "custom", paths });
      }),
      api.onGuard((message) => this.hearGuard(message)),
      api.onUpdateFound((update) => this.offerUpdate(update)),
      api.onTray("scan", () => void this.scan({ kind: "quick" })),
      api.onTray("update", () => void this.checkUpdate()),
    ]);
    try {
      const start = await api.startup();
      this.info = start.info;
      this.settings = this.saved = start.settings;
      this.lastScan = start.lastScan;
      this.guardActive = start.guard.active;
      this.guardTrouble = start.guard.trouble;
      this.addGuarded(start.guard.rows);
      if (start.updated) this.tell(this.t.updated(start.info.version));
      if (start.update) this.offerUpdate(start.update);
      if (start.openPaths.length > 0) {
        void this.scan({ kind: "custom", paths: start.openPaths });
      } else if (start.scanNow) {
        void this.scan({ kind: "quick" }, true);
      } else if (start.quickScan) {
        void this.scan({ kind: "quick" });
      }
      if (start.checkUpdate) void this.checkUpdate();
    } catch (error) {
      this.fail(error);
    }
  }

  tell(text: string, more: Partial<Omit<Toast, "id" | "text">> = {}) {
    toasts.show({ kind: "success", text, ...more });
  }

  fail(error: unknown) {
    const { code, detail } = api.toAppError(error);
    this.tell(this.t.errors[code] ?? this.t.errors.unknown ?? code, { kind: "error", detail });
  }

  private hearGuard(message: api.GuardMessage) {
    if (message.type === "state") {
      this.guardActive = message.active;
      this.guardTrouble = null;
    } else if (message.type === "trouble") {
      this.guardTrouble = message.detail;
      this.tell(this.t.guardTrouble, { kind: "error", detail: message.detail });
    } else {
      this.addGuarded(message.rows);
      const blocked = message.rows.filter((row) => row.item).length;
      const open = message.rows.length - blocked;
      const action = { label: this.t.seeResults, run: () => void (this.screen = "results") };
      if (blocked > 0) this.tell(this.t.guardBlocked(blocked, this.number(blocked)), { action });
      if (open > 0) {
        this.tell(this.t.guardFound(open, this.number(open)), { kind: "error", action });
      }
      void this.loadQuarantine();
    }
  }

  private addGuarded(rows: api.GuardRow[]) {
    const known = new Set(this.guarded.map((row) => row.id));
    const added = rows.filter((row) => !known.has(row.id)).reverse();
    this.guarded = [...added, ...this.guarded].slice(0, LIST_LIMIT);
  }

  applyTheme() {
    const root = document.documentElement;
    root.lang = this.settings.language;
    root.dataset.theme = this.theme;
    root.style.fontSize = `${this.settings.textSize}%`;
    for (const [name, value] of Object.entries(accentTokens(this.settings.accent, this.theme))) {
      root.style.setProperty(name, value);
    }
  }

  /** Saves one change after the other, because a later one contains the earlier. */
  async change(changes: Partial<api.Settings>) {
    const wanted = { ...this.settings, ...changes };
    this.settings = wanted;
    const save = this.saving.then(() => api.saveSettings(wanted));
    this.saving = save.catch(() => {});
    try {
      this.saved = await save;
      if (this.settings === wanted) this.settings = this.saved;
      this.tell(this.t.settingsSaved);
    } catch (error) {
      // Show what is really in effect, unless there is a newer change.
      if (this.settings === wanted) this.settings = this.saved;
      this.fail(error);
    }
  }

  async pickAndScan(folders: boolean) {
    try {
      const paths = await api.pickPaths(folders);
      if (paths.length > 0) await this.scan({ kind: "custom", paths });
    } catch (error) {
      this.fail(error);
    }
  }

  async exclude(folders: boolean) {
    try {
      const known = new Set(this.settings.exclusions.map((path) => JSON.stringify(path)));
      const added = (await api.pickPaths(folders)).filter((p) => !known.has(JSON.stringify(p)));
      if (added.length > 0) {
        await this.change({ exclusions: [...this.settings.exclusions, ...added] });
      }
    } catch (error) {
      this.fail(error);
    }
  }

  async scan(target: api.ScanTarget, atLogin = false) {
    if (this.phase === "running") {
      this.fail({ code: "scan_running", detail: "" });
      return;
    }
    this.screen = "scan";
    this.phase = "running";
    this.stopping = false;
    this.hasResults = false;
    this.progress = { files: 0, threats: 0, path: null };
    this.threats = [];
    this.unchecked = [];
    try {
      this.lastScan = await api.startScan(target, atLogin, (update) => this.receive(update));
      this.hasResults = true;
      this.phase = "done";
      this.tellResult(this.lastScan);
    } catch (error) {
      this.phase = "idle";
      this.fail(error);
    }
    if (this.installAfterScan && this.settings.installUpdates) void this.installUpdate();
  }

  private tellResult({ threats, cancelled }: api.ScanRecord) {
    if (threats > 0) {
      this.tell(this.t.doneThreats(threats, this.number(threats)), {
        kind: "error",
        action: { label: this.t.seeResults, run: () => void (this.screen = "results") },
      });
    } else {
      this.tell(cancelled ? this.t.doneStopped : this.t.doneClean);
    }
  }

  private receive(update: api.ScanUpdate) {
    if (update.type === "progress") {
      this.progress = { files: update.files, threats: update.threats, path: update.path };
    } else if (update.type === "threat") {
      if (this.threats.length < LIST_LIMIT) this.threats.push(update.threat);
    } else if (this.unchecked.length < LIST_LIMIT) {
      this.unchecked.push(update.item);
    }
  }

  async stopScan() {
    this.stopping = true;
    try {
      await api.cancelScan();
    } catch (error) {
      this.stopping = false;
      this.fail(error);
    }
  }

  /** Each file reports its own problem, so one failure does not hide the others. */
  async moveToQuarantine(threats: ThreatRow[]) {
    const chosen = threats.filter((threat) => !threat.item && !threat.moving);
    for (const threat of chosen) {
      threat.moving = true;
      threat.problem = undefined;
    }
    try {
      const outcomes = await api.quarantineThreats(chosen.map((threat) => threat.id));
      const results = new Map(outcomes.map((outcome) => [outcome.id, outcome]));
      for (const threat of chosen) {
        threat.item = results.get(threat.id)?.item;
        threat.problem = results.get(threat.id)?.error;
      }
      const moved = chosen.filter((threat) => threat.item).length;
      const failed = chosen.length - moved;
      if (moved > 0) this.tell(this.t.movedNow(moved, this.number(moved)));
      if (failed > 0) this.tell(this.t.notMoved(failed, this.number(failed)), { kind: "error" });
    } catch (error) {
      this.fail(error);
    }
    for (const threat of chosen) threat.moving = false;
  }

  /**
   * A restored file can run again, so the results must not call it locked away. Real-time protection
   * lets it be from now on, so there it is settled.
   */
  markRestored(id: string) {
    for (const threat of this.threats) {
      if (threat.item === id) threat.item = null;
    }
    this.guarded = this.guarded.filter((threat) => threat.item !== id);
  }

  async loadQuarantine() {
    try {
      this.quarantine = await api.listQuarantine();
    } catch (error) {
      this.fail(error);
    }
  }

  /** The app checks by itself as well, and then calls `offerUpdate`. */
  async checkUpdate() {
    if (this.updatePhase !== "idle") return;
    this.updatePhase = "checking";
    try {
      this.update = await api.checkUpdate();
      this.askingUpdate = this.update !== null;
      if (!this.update) this.tell(this.t.upToDate);
    } catch (error) {
      this.fail(error);
    }
    this.updatePhase = "idle";
  }

  private offerUpdate(update: api.UpdateInfo) {
    // The one that is being installed must not change under the user.
    if (this.updatePhase === "installing") return;
    this.update = update;
    this.askingUpdate = true;
    if (this.settings.installUpdates && this.info.canSelfUpdate) void this.installUpdate();
  }

  async installUpdate() {
    if (this.updatePhase === "installing") return;
    this.installAfterScan = this.phase === "running";
    if (this.installAfterScan) return;
    this.updatePhase = "installing";
    this.updatePercent = null;
    try {
      await api.installUpdate((percent) => (this.updatePercent = percent));
    } catch (error) {
      // The dialog would cover the message.
      this.askingUpdate = false;
      this.fail(error);
    }
    this.updatePhase = "idle";
  }
}

export const app = new AppState();
