import * as api from "./api.ts";
import { accentTokens } from "./color.ts";
import { dictionaries } from "./i18n/index.ts";

export type Screen = "scan" | "results" | "quarantine" | "cleanup" | "protect" | "settings";

export type ThreatRow = api.Threat & {
  moving?: boolean;
  /** Its item in quarantine, once moved. */
  item?: string | null;
  problem?: api.AppError;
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
};

const LIST_LIMIT = 1000;
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

class AppState {
  screen = $state<Screen>("scan");
  info = $state<api.AppInfo>({ version: "", canSelfUpdate: false, maxJobs: 1 });
  settings = $state.raw<api.Settings>(DEFAULT_SETTINGS);
  error = $state<api.AppError | null>(null);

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

  quarantine = $state<api.QuarantineList>({ items: [], damaged: 0 });

  update = $state<api.UpdateInfo | null>(null);
  updatePhase = $state<"idle" | "checking" | "current" | "installing">("idle");
  updatePercent = $state<number | null>(null);

  private systemDark = $state(systemDark.matches);

  movedThreats = $derived(this.threats.filter((threat) => threat.item).length);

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
    let openPaths: api.WirePath[] = [];
    try {
      const { info, settings, lastScan, ...rest } = await api.startup();
      openPaths = rest.openPaths;
      this.info = info;
      this.settings = settings;
      this.lastScan = lastScan;
    } catch (error) {
      this.fail(error);
    }
    if (this.settings.checkUpdates) void this.checkUpdate(true);
    await api.onFilesDropped((paths) => {
      if (this.phase !== "running" && paths.length > 0) void this.scan({ kind: "custom", paths });
    });
    if (openPaths.length > 0) void this.scan({ kind: "custom", paths: openPaths });
  }

  fail(error: unknown) {
    this.error = api.toAppError(error);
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

  async change(changes: Partial<api.Settings>) {
    const previous = this.settings;
    const wanted = { ...previous, ...changes };
    this.settings = wanted;
    try {
      await api.saveSettings(wanted);
    } catch (error) {
      // Show what is really in effect, unless there is a newer change.
      if (this.settings === wanted) this.settings = previous;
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

  async scan(target: api.ScanTarget) {
    if (this.phase === "running") return;
    this.error = null;
    this.screen = "scan";
    this.phase = "running";
    this.stopping = false;
    this.hasResults = false;
    this.progress = { files: 0, threats: 0, path: null };
    this.threats = [];
    this.unchecked = [];
    try {
      this.lastScan = await api.startScan(target, (update) => this.receive(update));
      this.hasResults = true;
      this.phase = "done";
    } catch (error) {
      this.phase = "idle";
      this.fail(error);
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
    await api.cancelScan();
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
        threat.problem = results.get(threat.id)?.error ?? undefined;
      }
    } catch (error) {
      this.fail(error);
    }
    for (const threat of chosen) threat.moving = false;
  }

  /** A restored file can run again, so the results must not call it locked away. */
  markRestored(id: string) {
    for (const threat of this.threats) {
      if (threat.item === id) threat.item = null;
    }
  }

  async loadQuarantine() {
    try {
      this.quarantine = await api.listQuarantine();
    } catch (error) {
      this.fail(error);
    }
  }

  /** A check that the user did not ask for stays silent when it fails. */
  async checkUpdate(silent = false) {
    this.updatePhase = "checking";
    try {
      this.update = await api.checkUpdate();
      this.updatePhase = this.update ? "idle" : "current";
    } catch (error) {
      this.updatePhase = "idle";
      if (!silent) this.fail(error);
    }
  }

  async installUpdate() {
    this.updatePhase = "installing";
    this.updatePercent = null;
    try {
      await api.installUpdate((percent) => (this.updatePercent = percent));
    } catch (error) {
      this.fail(error);
    }
    this.updatePhase = "idle";
  }
}

export const app = new AppState();
