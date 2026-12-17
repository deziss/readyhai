"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowLeft, Plus, RefreshCw, RotateCcw, Save, Settings, SlidersHorizontal } from "lucide-react";
import { apiRequest, notify, useApiTokenVersion } from "@/lib/api";
import { AppearanceSettings } from "./AppearanceSettings";
import { ViewSubbar } from "./ViewSubbar";
import { EmptyState, Panel, Skeleton } from "./ui";

/**
 * Control styles in the comp 02 (`design-comps/02-graphite-refined`) discipline: one 4px rhythm
 * (gap/pad steps of 4), `rounded-sm` control radius (--radius-sm, 5px), one focus ring idiom — the
 * unlayered global `:focus-visible` outline plus the `--rh-focus-offset` convention — and mono
 * where the text is a value (paths, ids, counts). One saffron primary per action group; every
 * other button is a ghost (transparent, line border, muted ink).
 */
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
/**
 * Form controls. `min-h-11` on phones reaches the 44px tap target and `sm:min-h-0` hands the height
 * back to the text rhythm from `sm` up. The phone font size is 16px because iOS Safari zooms the
 * whole page when a smaller field takes focus; from `sm` the control returns to `text-xs`, so the
 * type scale is unchanged on tablet/desktop. (This is the only place the 16px goes: the surrounding
 * labels/hints keep their scaled sizes.) The ring is the global outline itself — never
 * `outline-none` — so the focus ring survives in every theme.
 */
const INPUT =
  "px-3 py-1.5 min-h-11 sm:min-h-0 rounded-sm bg-rh-bg border border-rh-line text-[16px] sm:text-xs text-rh-text placeholder:text-rh-muted transition-colors hover:border-rh-line-strong focus-visible:border-rh-primary " +
  FOCUS;
const BTN_GHOST = `inline-flex min-h-11 sm:min-h-9 items-center justify-center gap-1.5 px-3 py-1.5 rounded-[6px] border border-rh-line bg-transparent text-rh-muted text-xs font-medium transition-colors hover:bg-rh-hover hover:text-rh-text cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_PRIMARY = `inline-flex min-h-11 sm:min-h-9 items-center justify-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover active:scale-[0.98] text-rh-on-primary text-xs font-semibold transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_DANGER = `inline-flex min-h-11 sm:min-h-0 items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-sm border border-rh-nogo/60 bg-transparent text-rh-nogo hover:bg-rh-nogo/10 text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
/**
 * Small status pill: 22px, fully round, word always present (colour never carries it alone). No
 * background here on purpose: every call site supplies its own tone tint, so no default tone can
 * fight the intended one in the CSS cascade.
 */
const CHIP = "inline-flex h-[22px] items-center gap-1 rounded-full border border-rh-line px-2 text-xs font-medium whitespace-nowrap";
const MUTED_NOTE = "text-xs text-rh-muted";
/** Field/section label: heading weight, never an uppercase kicker (comp 02 bans eyebrows above headings). */
const FIELD_LABEL = "text-ui font-semibold text-rh-text";
/** One read-only fact row (comp 02 `.kv`): micro label left, mono tabular value right. */
const KV_V = "rh-kv__v tnum";
/**
 * Table cells inside a panel: horizontal rhythm from the panel padding token, vertical rhythm from
 * `tr.rh-density-row` (which derives padding from --rh-row-h, the density token) — no py-* here.
 */
const CELL = "px-3 text-left align-top first:pl-0 last:pr-0";
const TH = "px-3 py-2 text-left align-middle font-medium text-rh-muted first:pl-0 last:pr-0";
const ROW = "rh-density-row border-b border-rh-line/50 last:border-0 transition-colors hover:bg-rh-raised/40";

// ---------------------------------------------------------------------------
// API shapes (GET/PUT/DELETE /api/settings, GET /api/settings/checks, GET /api/rbac)
// ---------------------------------------------------------------------------

export type TriState = "auto" | "on" | "off";

const TRI_STATES: readonly TriState[] = ["auto", "on", "off"];
const TRI_LABEL: Record<TriState, string> = { auto: "Auto", on: "On", off: "Off" };

export interface IntegrationsDoc {
  tools: TriState;
  plugins: TriState;
  intrusive: TriState;
}

export interface SettingsToggleEntry {
  id: string;
  enabled: TriState;
}

export interface SettingsResponse {
  /** Effective settings file path, or null when the server has none. */
  path: string | null;
  exists: boolean;
  editable: boolean;
  /** Write epoch: increments per write. */
  version: number;
  effective: {
    integrations: IntegrationsDoc;
    toggle: SettingsToggleEntry[];
    /** Server releases that report the sections put them here (see settings_api.rs). */
    vulndb?: VulnDbInfo | null;
    exploits?: ExploitsInfo | null;
  };
  override_count: number;
  /** True when a READYHAI_SETTINGS env file is being overridden by the data-dir file. */
  shadowing_env: boolean;
  /**
   * Vulnerability database status from `effective.vulndb` (display-only on this
   * card, carried back on every save). Older backends omit the section entirely:
   * treat it as not reported.
   */
  vulndb?: VulnDbInfo | null;
  /**
   * Exploitation verification (`POST /api/exploits/run`) from `effective.exploits`.
   * Editable: while the card is visible the section rides along in every PUT,
   * exactly like vulndb. Older backends omit it: the card hides itself.
   */
  exploits?: ExploitsInfo | null;
}

export interface VulnDbInfo {
  enabled: boolean;
  /** Absolute path, or null when the default data dir is used. */
  path: string | null;
}

export interface ExploitsInfo {
  /** When false the server refuses verification runs (POST /api/exploits/run → 409). */
  enabled: boolean;
  /** Verification probes allowed per run. The server bounds it to 1..=100. */
  max_probes: number;
}

/** Server bounds and defaults for exploits (settings.rs Exploits::default/validate). */
export const MAX_PROBES_MIN = 1;
export const MAX_PROBES_MAX = 100;
const EXPLOITS_DEFAULT: ExploitsInfo = { enabled: false, max_probes: 25 };

/** Sections live under `effective` on current servers and were read at the top
 * level by earlier builds; accept either shape. */
export function exploitsOf(d: SettingsResponse | null | undefined): ExploitsInfo | null | undefined {
  return d?.effective?.exploits ?? d?.exploits;
}

/**
 * Normalizes the wire section into a draft: a boolean enabled, and a max_probes
 * that always satisfies the server bounds (a present section is sent back on
 * every Save, so an out-of-range draft would make the whole PUT 400). Unknown
 * values fall back to the built-in settings defaults (off, 25 probes), matching
 * the tolerant readers elsewhere.
 */
export function normalizeExploits(x: ExploitsInfo | null | undefined): ExploitsInfo {
  const enabled = x?.enabled === true;
  let maxProbes = EXPLOITS_DEFAULT.max_probes;
  if (typeof x?.max_probes === "number" && Number.isFinite(x.max_probes)) {
    maxProbes = Math.round(x.max_probes);
  }
  if (maxProbes < MAX_PROBES_MIN) maxProbes = MAX_PROBES_MIN;
  if (maxProbes > MAX_PROBES_MAX) maxProbes = MAX_PROBES_MAX;
  return { enabled, max_probes: maxProbes };
}

export interface SettingsCheckInfo {
  id: string;
  title: string;
  source: string; // "builtin" | "plugin"
  kinds: string[];
  profile: string;
  intrusive: boolean;
  /** Effective settings decision: true unless a toggle disables this check. */
  enabled: boolean;
  decided_by: string; // "auto" | "settings" | "integrations" | "gate"
  reason: string | null;
}

interface RbacKey {
  name: string;
  role: string;
  fingerprint: string;
}

interface RbacResponse {
  enabled: boolean;
  mode: string; // "auto" | "on" | "off"
  file: string | null;
  boot_admin: boolean;
  keys: RbacKey[];
  counts: { viewer: number; operator: number; admin: number };
}

// ---------------------------------------------------------------------------
// Draft helpers
// ---------------------------------------------------------------------------

function normalizeIntegrations(i: IntegrationsDoc | undefined): IntegrationsDoc {
  return {
    tools: i?.tools ?? "auto",
    plugins: i?.plugins ?? "auto",
    intrusive: i?.intrusive ?? "auto",
  };
}

function togglesToMap(entries: SettingsToggleEntry[]): Record<string, TriState> {
  const map: Record<string, TriState> = {};
  for (const e of entries) {
    if (e && typeof e.id === "string") map[e.id] = e.enabled ?? "auto";
  }
  return map;
}

/**
 * Turn the draft toggle map back into the wire list. Entries set to "auto" are
 * dropped unless the id was already present in the saved document (an explicit
 * "auto" entry overrides lower-level defaults and must be preserved).
 */
function togglesToEntries(
  map: Record<string, TriState>,
  keepAutoIds: ReadonlySet<string>
): SettingsToggleEntry[] {
  return Object.keys(map)
    .sort()
    .filter((id) => map[id] !== "auto" || keepAutoIds.has(id))
    .map((id) => ({ id, enabled: map[id] }));
}

function fingerprint(
  integrations: IntegrationsDoc,
  toggle: SettingsToggleEntry[],
  exploits: ExploitsInfo | null
): string {
  // Key order must be fixed on both sides: the server's JSON key order can
  // differ from our object literals, and JSON.stringify is order-sensitive.
  const canonicalIntegrations = INTEGRATION_ROWS.map((r) => [r.key, integrations[r.key]] as const);
  const canonicalToggle = [...toggle]
    .sort((a, b) => (a.id < b.id ? -1 : 1))
    .map((e) => [e.id, e.enabled] as const);
  const canonicalExploits = exploits
    ? ([
        ["enabled", exploits.enabled],
        ["max_probes", exploits.max_probes],
      ] as const)
    : null;
  return JSON.stringify({
    integrations: canonicalIntegrations,
    toggle: canonicalToggle,
    exploits: canonicalExploits,
  });
}

// ---------------------------------------------------------------------------
// Small pieces
// ---------------------------------------------------------------------------

/** Tri-state segmented control (auto / on / off). */
function TriStateSegment({
  name,
  value,
  disabled = false,
  onSelect,
}: {
  name: string;
  value: TriState;
  disabled?: boolean;
  onSelect: (v: TriState) => void;
}) {
  return (
    <div
      role="group"
      aria-label={name}
      className="inline-flex w-fit items-center gap-1 rounded-sm border border-rh-line bg-rh-bg p-1"
    >
      {TRI_STATES.map((v) => {
        const active = value === v;
        return (
          <button
            key={v}
            type="button"
            onClick={() => onSelect(v)}
            disabled={disabled}
            aria-pressed={active}
            /* Segmented chip (the AppearanceSettings choice idiom): the selected chip takes the
               accent selection tint — accent means selection, never a verdict — the rest are ghosts. */
            className={`min-h-11 min-w-12 sm:min-h-0 rounded-sm border px-2.5 py-1 text-xs text-center font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS} ${
              active
                ? "border-rh-primary/60 bg-rh-primary/12 text-rh-text font-semibold"
                : "border-transparent text-rh-muted hover:bg-rh-raised hover:text-rh-text"
            }`}
          >
            {TRI_LABEL[v]}
          </button>
        );
      })}
    </div>
  );
}

const INTEGRATION_ROWS: { key: keyof IntegrationsDoc; label: string; help: string }[] = [
  {
    key: "tools",
    label: "Tools",
    help: "Bundled scanner tools (e.g. Nuclei). auto enables the ones that are installed and applicable.",
  },
  {
    key: "plugins",
    label: "Plugins",
    help: "External plugin scanners. auto follows the plugin registry.",
  },
  {
    key: "intrusive",
    label: "Intrusive",
    help: "Checks that can modify or load the target. auto defers to the scan gate; the server rejects forcing this on.",
  },
];

// ---------------------------------------------------------------------------
// View
// ---------------------------------------------------------------------------

interface SettingsViewProps {
  onBackToStudio?: () => void;
}

export function SettingsView({ onBackToStudio }: SettingsViewProps) {
  const tokenVersion = useApiTokenVersion();

  // /api/settings (server document + editable draft)
  const [doc, setDoc] = useState<SettingsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draftIntegrations, setDraftIntegrations] = useState<IntegrationsDoc>({
    tools: "auto",
    plugins: "auto",
    intrusive: "auto",
  });
  const [draftToggles, setDraftToggles] = useState<Record<string, TriState>>({});
  const [intrusiveWarning, setIntrusiveWarning] = useState(false);
  /**
   * Exploitation draft; null while the backend does not report `effective.exploits`
   * (older servers). While non-null the section rides along in every PUT, like vulndb.
   */
  const [draftExploits, setDraftExploits] = useState<ExploitsInfo | null>(null);

  // Save/reset state
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);

  // /api/settings/checks
  const [checks, setChecks] = useState<SettingsCheckInfo[] | null>(null);
  const [checksLoading, setChecksLoading] = useState(true);
  const [checksError, setChecksError] = useState<string | null>(null);
  const [customId, setCustomId] = useState("");
  const [customError, setCustomError] = useState<string | null>(null);

  // /api/rbac
  const [rbac, setRbac] = useState<RbacResponse | null>(null);
  const [rbacLoading, setRbacLoading] = useState(true);
  const [rbacDenied, setRbacDenied] = useState(false);
  const [rbacError, setRbacError] = useState<string | null>(null);

  // Open findings for the vuln database card. null = unknown (old backend, 404, or error).
  const [openVulnCount, setOpenVulnCount] = useState<number | null>(null);

  /** Ids the saved document toggles explicitly; their "auto" drafts must survive serialization. */
  const savedToggleIds = useMemo(
    () => new Set((doc?.effective.toggle ?? []).map((e) => e.id)),
    [doc]
  );

  const applyDoc = useCallback((d: SettingsResponse) => {
    setDoc(d);
    setDraftIntegrations(normalizeIntegrations(d.effective?.integrations));
    setDraftToggles(togglesToMap(d.effective?.toggle ?? []));
    const exploits = exploitsOf(d);
    setDraftExploits(exploits && typeof exploits.enabled === "boolean" ? normalizeExploits(exploits) : null);
    setIntrusiveWarning(false);
    setSaveError(null);
    setCustomError(null);
  }, []);

  const loadSettings = useCallback(
    () =>
      apiRequest<SettingsResponse>("/api/settings", { label: "Loading settings" }).then((r) => {
        if (r.ok && r.data) {
          applyDoc(r.data);
          setSaveMessage(null);
          setLoadError(null);
        } else {
          setLoadError(r.ok ? "Loading settings failed: empty response." : r.error);
        }
        setLoading(false);
      }),
    [applyDoc]
  );

  const loadChecks = useCallback(
    () =>
      apiRequest<{ checks?: SettingsCheckInfo[] }>("/api/settings/checks", {
        label: "Loading checks",
      }).then((r) => {
        if (r.ok && r.data) {
          setChecks(Array.isArray(r.data.checks) ? r.data.checks : []);
          setChecksError(null);
        } else {
          setChecksError(r.ok ? "Loading checks failed: empty response." : r.error);
        }
        setChecksLoading(false);
      }),
    []
  );

  const loadRbac = useCallback(
    () =>
      apiRequest<RbacResponse>("/api/rbac", { label: "Loading RBAC status" }).then((r) => {
        if (r.ok) {
          if (r.data) {
            setRbac(r.data);
            setRbacDenied(false);
            setRbacError(null);
          } else {
            setRbacError("Loading RBAC status failed: empty response.");
          }
        } else if (r.status === 403) {
          setRbacDenied(true);
          setRbacError(null);
        } else {
          setRbacError(r.error);
        }
        setRbacLoading(false);
      }),
    []
  );

  const loadOpenVulns = useCallback(
    () =>
      apiRequest<{ count?: number; vulns?: unknown[] }>("/api/vulns?status=open", {
        label: "Loading findings",
      }).then((r) => {
        // Any failure (404 on an older backend, 401, network) just means "unknown".
        if (r.ok && r.data && typeof r.data.count === "number" && r.data.count >= 0) {
          setOpenVulnCount(r.data.count);
        } else {
          setOpenVulnCount(null);
        }
      }),
    []
  );

  useEffect(() => {
    loadSettings();
    loadChecks();
    loadRbac();
    loadOpenVulns();
  }, [loadSettings, loadChecks, loadRbac, loadOpenVulns, tokenVersion]);

  const refresh = () => {
    setLoading(true);
    setChecksLoading(true);
    setRbacLoading(true);
    loadSettings();
    loadChecks();
    loadRbac();
    loadOpenVulns();
  };

  // Dirty tracking: compare the draft with the saved document in wire shape.
  const dirty = useMemo(() => {
    if (!doc) return false;
    const savedExploits = exploitsOf(doc);
    const server = fingerprint(
      doc.effective.integrations,
      doc.effective.toggle,
      savedExploits && typeof savedExploits.enabled === "boolean"
        ? normalizeExploits(savedExploits)
        : null
    );
    const draft = fingerprint(
      draftIntegrations,
      togglesToEntries(draftToggles, savedToggleIds),
      draftExploits
    );
    return server !== draft;
  }, [doc, draftIntegrations, draftToggles, savedToggleIds, draftExploits]);

  function setIntegration(key: keyof IntegrationsDoc, next: TriState) {
    // The backend rejects integrations.intrusive = "on": never select it, just warn.
    if (key === "intrusive" && next === "on") {
      setIntrusiveWarning(true);
      return;
    }
    setIntrusiveWarning(false);
    setSaveMessage(null);
    setDraftIntegrations((prev) => ({ ...prev, [key]: next }));
  }

  function setToggle(id: string, next: TriState) {
    setSaveMessage(null);
    setDraftToggles((prev) => ({ ...prev, [id]: next }));
  }

  function setExploitsEnabled(next: boolean) {
    setSaveMessage(null);
    setDraftExploits((prev) => (prev ? { ...prev, enabled: next } : prev));
  }

  function setExploitsMaxProbes(next: number) {
    setSaveMessage(null);
    setDraftExploits((prev) =>
      prev
        ? { ...prev, max_probes: Math.min(MAX_PROBES_MAX, Math.max(MAX_PROBES_MIN, Math.round(next))) }
        : prev
    );
  }

  function removeToggle(id: string) {
    setSaveMessage(null);
    setDraftToggles((prev) => {
      const map = { ...prev };
      delete map[id];
      return map;
    });
  }

  function addCustomToggle() {
    const id = customId.trim();
    if (!id) {
      setCustomError("Enter a check id or glob, e.g. tool.nuclei or plugin.*");
      return;
    }
    if (/\s/.test(id)) {
      setCustomError("The id cannot contain spaces.");
      return;
    }
    if (draftToggles[id] !== undefined) {
      setCustomError("That id already has a toggle in this draft.");
      return;
    }
    setCustomError(null);
    setCustomId("");
    setToggle(id, "on");
  }

  async function save() {
    if (!doc || !dirty) return;
    setSaving(true);
    setSaveError(null);
    setSaveMessage(null);
    const payload: {
      integrations: IntegrationsDoc;
      toggle: SettingsToggleEntry[];
      exploits?: ExploitsInfo;
    } = {
      integrations: draftIntegrations,
      toggle: togglesToEntries(draftToggles, savedToggleIds),
    };
    // Like vulndb, once the section exists it rides along in every PUT so a
    // partial payload can never silently reset the server's exploitation config.
    if (draftExploits) payload.exploits = { ...draftExploits };
    const r = await apiRequest<SettingsResponse>("/api/settings", {
      method: "PUT",
      json: payload,
      label: "Save settings",
    });
    setSaving(false);
    if (r.ok) {
      if (r.data) {
        applyDoc(r.data);
        setSaveMessage(`Settings saved (version ${r.data.version}).`);
        notify("Settings saved.", "info");
      } else {
        setSaveError("Save settings failed: empty response.");
      }
    } else {
      // 400 (bad payload/glob) and 403 (viewer/operator) messages surface as returned.
      setSaveError(r.error);
      notify(r.error);
    }
  }

  function discard() {
    if (doc) applyDoc(doc);
  }

  async function resetToDefaults() {
    if (!window.confirm("Reset to defaults? This removes the server settings overrides.")) return;
    setResetting(true);
    setSaveError(null);
    setSaveMessage(null);
    const r = await apiRequest<SettingsResponse>("/api/settings", {
      method: "DELETE",
      label: "Reset settings",
    });
    setResetting(false);
    if (r.ok) {
      if (r.data) {
        applyDoc(r.data);
        setSaveMessage("Settings reset to defaults.");
        notify("Settings reset to defaults.", "info");
      } else {
        setSaveError("Reset settings failed: empty response.");
      }
    } else {
      setSaveError(r.error);
      notify(r.error);
    }
  }

  // Draft-only ids (custom entries/globs) that no known check row already renders.
  const customToggleIds = useMemo(() => {
    const known = new Set((checks ?? []).map((c) => c.id));
    return Object.keys(draftToggles)
      .filter((id) => !known.has(id))
      .sort();
  }, [draftToggles, checks]);

  const busy = saving || resetting;
  /** Wire section for the Exploitation card; null on backends without it. */
  const docExploits =
    doc && typeof exploitsOf(doc)?.enabled === "boolean" ? exploitsOf(doc) : null;
  /** Denominator for the per-role key meters; 0 keys is shown as an empty track, not a fake bar. */
  const totalKeys = rbac ? rbac.counts.viewer + rbac.counts.operator + rbac.counts.admin : 0;

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-rh-bg overflow-hidden">
      {/* Top subbar: the shared 44px idiom. Buttons moved here verbatim (same handlers/classNames);
          they wrap onto their own line at 390px because ViewSubbar is flex-wrap. */}
      <ViewSubbar
        icon={Settings}
        title="Settings"
        description="Server tool integrations and access control"
        count={doc?.version}
        countLabel={doc ? `v${doc.version}${doc.exists ? "" : " · defaults"}` : undefined}
        aside={
          dirty ? (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rh-cond">
              <span className="rh-dot rh-dot--cond" aria-hidden="true" />
              unsaved changes
            </span>
          ) : null
        }
        actions={
          <>
            {onBackToStudio && (
              <button
                type="button"
                onClick={onBackToStudio}
                className={BTN_GHOST}
                title="Return to Agent Studio"
              >
                <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Back to Studio</span>
              </button>
            )}
            <button type="button" onClick={refresh} className={BTN_GHOST} title="Reload settings, checks and RBAC">
              <RefreshCw
                className={`w-3.5 h-3.5 ${loading || checksLoading || rbacLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              Refresh
            </button>
            {dirty && (
              <>
                <button type="button" onClick={discard} disabled={busy} className={BTN_GHOST} title="Discard the draft and show the saved document again">
                  Discard
                </button>
                <button
                  type="button"
                  onClick={save}
                  disabled={busy || !doc}
                  className={BTN_PRIMARY}
                  title="Save the whole settings document"
                >
                  <Save className="w-3.5 h-3.5" aria-hidden="true" />
                  {saving ? "Saving..." : "Save"}
                </button>
              </>
            )}
          </>
        }
      />

      {/* Load/save result strip: long server messages must wrap, never widen the page. */}
      {(loadError || saveError || saveMessage) && (
        <div className="shrink-0 px-4 pt-3 sm:px-6 space-y-2">
          {loadError && (
            <p role="alert" className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere rounded-[6px] border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 text-xs">
              {loadError}
            </p>
          )}
          {saveError && (
            <p role="alert" className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere rounded-[6px] border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 text-xs">
              {saveError}
            </p>
          )}
          {saveMessage && !saveError && (
            <p className="w-full max-w-full min-w-0 overflow-wrap-anywhere rounded-[6px] border border-rh-go/40 bg-rh-go/10 px-3 py-2 text-xs text-rh-go">
              {saveMessage}
            </p>
          )}
        </div>
      )}

      {/* Body */}
      <div className="flex-1 min-h-0 overflow-y-auto p-4 lg:p-6">
        <div className="grid w-full grid-cols-1 items-start gap-4 xl:grid-cols-12">
          {/*
            Browser preferences sit alongside/above the server document on purpose: they need no backend, so
            they must stay reachable when the settings file is missing or unreadable.
          */}
          <div className="flex w-full flex-col gap-4 xl:col-span-5">
            <AppearanceSettings />
            {doc && (
              <Panel
                title="Access control (RBAC)"
                hint="Read-only view of the server RBAC status. Editing rbac.toml requires access to the server."
              >
                {rbacLoading && !rbac && !rbacDenied && !rbacError ? (
                  <Skeleton rows={4} />
                ) : rbacDenied ? (
                  <p className={`${MUTED_NOTE} min-w-0 max-w-prose`}>
                    RBAC details require admin. Your role can see settings but not keys.
                  </p>
                ) : rbacError ? (
                  <p role="alert" className="rh-rowmsg max-w-full min-w-0 overflow-wrap-anywhere">
                    {rbacError}
                  </p>
                ) : rbac ? (
                  <div className="flex flex-col gap-3">
                    {/* Read-only permission summary: same kv idiom as the file card above. */}
                    <div className="flex flex-col">
                      <div className="rh-kv flex-wrap">
                        <span className="rh-kv__k">Status</span>
                        <span className="inline-flex min-w-0 items-center justify-end gap-2">
                          <span
                            className={`rh-dot ${rbac.enabled ? "rh-dot--go" : ""}`}
                            aria-hidden="true"
                          />
                          <span
                            className={CHIP + (rbac.enabled ? " bg-rh-go/15 text-rh-go" : " bg-rh-raised text-rh-muted")}
                          >
                            {rbac.enabled ? "RBAC enabled" : "RBAC disabled"}
                          </span>
                        </span>
                      </div>
                      <div className="rh-kv flex-wrap">
                        <span className="rh-kv__k">Mode</span>
                        <span className={KV_V}>{rbac.mode}</span>
                      </div>
                      <div className="rh-kv flex-wrap">
                        <span className="rh-kv__k">File</span>
                        {rbac.file ? (
                          <span className={KV_V}>{rbac.file}</span>
                        ) : (
                          // Never set: an em dash with the reason, not "not configured" in prose.
                          <span className="rh-ne max-w-full">
                            <span className="rh-ne__value" aria-hidden="true">
                              —
                            </span>
                            <span className="rh-ne__caption break-words">not configured</span>
                          </span>
                        )}
                      </div>
                      {rbac.boot_admin ? (
                        <div className="rh-kv flex-wrap">
                          <span className="rh-kv__k">Boot admin</span>
                          <span className="inline-flex min-w-0 items-center justify-end gap-2">
                            <span className="rh-dot rh-dot--cond" aria-hidden="true" />
                            <span
                              className={CHIP + " bg-rh-cond/15 text-rh-cond"}
                              title="A bootstrap admin route is active on this server"
                            >
                              boot admin enabled
                            </span>
                          </span>
                        </div>
                      ) : null}
                      {(["viewer", "operator", "admin"] as const).map((role) => (
                        <div key={role} className="rh-kv flex-wrap">
                          <span className="rh-kv__k">{role} keys</span>
                          <span className="flex w-24 min-w-0 items-center justify-end gap-2 sm:w-32">
                            {/* Share of the registered keys; a bar per role so the roster reads as a
                                distribution instead of three loose numbers. */}
                            <span className="rh-bar flex-1" role="presentation" aria-hidden="true">
                              <span
                                className="rh-bar__fill"
                                style={{
                                  width: `${
                                    totalKeys ? (rbac.counts[role] / totalKeys) * 100 : 0
                                  }%`,
                                }}
                              />
                            </span>
                            <span className={KV_V}>{rbac.counts[role]}</span>
                          </span>
                        </div>
                      ))}
                    </div>

                    {rbac.keys.length === 0 ? (
                      <EmptyState
                        title="No API keys are registered."
                        detail="The RBAC file this server loaded contains no keys, so only the boot admin route can write."
                      />
                    ) : (
                      /* Scrolling inside the panel keeps a long fingerprint from widening the page. */
                      <div className="overflow-x-auto">
                        <table className="w-full min-w-[420px] text-left text-xs">
                          <thead>
                            <tr className="border-b border-rh-line text-rh-muted">
                              <th className={TH}>Name</th>
                              <th className={TH}>Role</th>
                              <th className={TH}>Fingerprint</th>
                            </tr>
                          </thead>
                          <tbody>
                            {rbac.keys.map((k) => (
                              <tr key={`${k.name}-${k.fingerprint}`} className={ROW}>
                                <td className={`${CELL} min-w-0 break-words text-rh-text`}>{k.name}</td>
                                <td className={CELL}>
                                  <span className={`${CHIP} bg-rh-raised text-rh-muted`}>{k.role}</span>
                                </td>
                                <td className={`${CELL} min-w-0 break-words font-mono text-rh-muted`}>{k.fingerprint}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    <p className={`${MUTED_NOTE} min-w-0 max-w-prose`}>
                      Read-only here: edit rbac.toml on the server and restart it to change keys.
                    </p>
                  </div>
                ) : (
                  <span className="rh-ne max-w-full">
                    <span className="rh-ne__value" aria-hidden="true">
                      —
                    </span>
                    <span className="rh-ne__caption break-words">RBAC status unavailable.</span>
                  </span>
                )}
              </Panel>
            )}
          </div>

          {loading && !doc ? (
            <Panel
              title="Server settings"
              hint="Loading the settings document, the checks list and the RBAC status."
              className="w-full xl:col-span-7"
            >
              <Skeleton rows={5} />
            </Panel>
          ) : loadError && !doc ? (
            <Panel title="Server settings" className="w-full xl:col-span-7">
              <p role="alert" className="rh-rowmsg max-w-full min-w-0 overflow-wrap-anywhere">
                {loadError}
              </p>
            </Panel>
          ) : doc ? (
            <div className="flex w-full flex-col gap-4 xl:col-span-7">
            {/* File status: read-only facts, so they are kv rows rather than a prose line. */}
            <Panel
              title="Settings file"
              hint={
                doc.shadowing_env
                  ? "A READYHAI_SETTINGS env file is present but the data-dir file shadows it."
                  : undefined
              }
            >
              <div className="flex flex-col">
                <div className="rh-kv flex-wrap">
                  <span className="rh-kv__k">Path</span>
                  {doc.path ? (
                    <span className={KV_V}>
                      {doc.path}
                      {doc.exists ? "" : " (does not exist yet)"}
                    </span>
                  ) : (
                    // The deployment never set a settings file: em dash plus the server's own
                    // wording, never an empty cell and never a made-up path.
                    <span className="rh-ne max-w-full">
                      <span className="rh-ne__value" aria-hidden="true">
                        —
                      </span>
                      <span className="rh-ne__caption break-words">not configured</span>
                    </span>
                  )}
                </div>
                <div className="rh-kv flex-wrap">
                  <span className="rh-kv__k">Status</span>
                  <span className="inline-flex min-w-0 items-center justify-end gap-2 text-right text-xs">
                    <span
                      className={`rh-dot ${doc.editable ? "rh-dot--go" : "rh-dot--cond"}`}
                      aria-hidden="true"
                    />
                    {doc.editable ? (
                      <span className="min-w-0 break-words text-rh-go">writable by the server</span>
                    ) : (
                      <span className="min-w-0 break-words text-rh-cond">
                        read-only (the server cannot write this file)
                      </span>
                    )}
                  </span>
                </div>
                <div className="rh-kv flex-wrap">
                  <span className="rh-kv__k">Overrides</span>
                  <span className={KV_V}>{doc.override_count}</span>
                </div>
              </div>
            </Panel>

            {/* Section 1: Integrations */}
            <Panel
              title="Integrations"
              hint="Tri-state defaults for scanner categories. auto lets ReadyHai decide what a scan uses."
            >
              {/* Comp 02 field rows: label above, quiet help beneath, control opposite; hairline
                  between rows, 4/8px gaps, 12px vertical pad (the .rh-kv row rhythm). */}
              <div className="flex flex-col divide-y divide-rh-line">
                {INTEGRATION_ROWS.map(({ key, label, help }) => (
                  <div
                    key={key}
                    className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between sm:gap-6"
                  >
                    <div className="min-w-0">
                      <p className={FIELD_LABEL}>{label}</p>
                      <p className={`${MUTED_NOTE} max-w-prose`}>{help}</p>
                      {key === "intrusive" && intrusiveWarning && (
                        <p role="alert" className="rh-rowmsg mt-1 max-w-full min-w-0 overflow-wrap-anywhere text-rh-cond">
                          Intrusive checks cannot be forced on from here. The server rejects
                          intrusive = on; pick auto (the gate decides) or off.
                        </p>
                      )}
                    </div>
                    <TriStateSegment
                      name={`Integration setting for ${label}`}
                      value={draftIntegrations[key]}
                      disabled={busy}
                      onSelect={(v) => setIntegration(key, v)}
                    />
                  </div>
                ))}
              </div>
              {/* Danger zone: the destructive action carries a nogo tint on the GROUP (frame +
                  button), never a verdict chip — nothing here claims a FAIL verdict. Saved-document
                  note stays with the write flow because that is where it was grouped. */}
              <div className="mt-4 flex flex-col gap-2 rounded-sm border border-rh-nogo/30 bg-rh-nogo/5 p-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4" data-rh-danger-zone="true">
                <p className={`${MUTED_NOTE} min-w-0 max-w-prose`}>
                  Saving replaces the whole settings document. Viewers and operators see an error
                  here: saving requires the admin role.
                </p>
                <button
                  type="button"
                  onClick={resetToDefaults}
                  disabled={busy || !doc.editable}
                  className={BTN_DANGER + " shrink-0"}
                  title="Reset the server settings to built-in defaults"
                >
                  <RotateCcw className={`w-3.5 h-3.5 ${resetting ? "animate-spin" : ""}`} aria-hidden="true" />
                  Reset to defaults
                </button>
              </div>
            </Panel>

            {/* Section 1b: Vulnerability database (display-only) */}
            <Panel
              title="Vulnerability database"
              hint="Where recorded findings live and how many are open. Read-only: triage findings on the Vulns page or with the readyhai vulns CLI."
            >
              {doc.vulndb && typeof doc.vulndb.enabled === "boolean" ? (
                <div className="flex flex-col">
                  <div className="rh-kv flex-wrap">
                    <span className="rh-kv__k">Status</span>
                    <span className="inline-flex min-w-0 items-center justify-end gap-2">
                      <span
                        className={`rh-dot ${doc.vulndb.enabled ? "rh-dot--go" : ""}`}
                        aria-hidden="true"
                      />
                      <span
                        className={
                          CHIP +
                          (doc.vulndb.enabled ? " bg-rh-go/15 text-rh-go" : " bg-rh-raised text-rh-muted")
                        }
                      >
                        {doc.vulndb.enabled ? "vuln database enabled" : "vuln database disabled"}
                      </span>
                    </span>
                  </div>
                  <div className="rh-kv flex-wrap">
                    <span className="rh-kv__k">Path</span>
                    <span className={KV_V}>{doc.vulndb.path ?? "default data dir"}</span>
                  </div>
                  <div className="rh-kv flex-wrap">
                    <span className="rh-kv__k">Open findings</span>
                    {openVulnCount === null ? (
                      // Not evaluated: the findings feed did not answer (old backend or an error),
                      // which must never be read as "zero open findings".
                      <span className="rh-ne max-w-full">
                        <span className="rh-ne__value" aria-hidden="true">
                          —
                        </span>
                        <span className="rh-ne__caption break-words">
                          not reported by this backend version
                        </span>
                      </span>
                    ) : (
                      // A real zero: the count came back and it is zero. No tone utility here:
                      // `.rh-kv__v` is unlayered, so a colour class on the same node never wins.
                      <span className={KV_V}>{openVulnCount}</span>
                    )}
                  </div>
                </div>
              ) : (
                <div className="flex flex-col items-start gap-2">
                  <span className="rh-ne max-w-full">
                    <span className="rh-ne__value" aria-hidden="true">
                      —
                    </span>
                    <span className="rh-ne__caption break-words">not reported by this backend</span>
                  </span>
                  <p className={`${MUTED_NOTE} min-w-0 max-w-prose`}>
                    Vulnerability database status is not reported by this backend version. Update the
                    server to see its path and open-finding count here.
                  </p>
                </div>
              )}
            </Panel>

            {/* Section 1c: Exploitation verification (editable, rides along in every PUT) */}
            {docExploits && (
              <Panel
                title="Exploitation"
                hint="Safe verification of recorded findings. While disabled the server refuses verification runs; the Vulns page shows a Verify button for findings an exploit template covers."
              >
                <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:gap-x-4">
                  <button
                    type="button"
                    role="switch"
                    aria-checked={draftExploits?.enabled ?? false}
                    aria-label="Exploitation enabled"
                    disabled={!doc.editable || !draftExploits}
                    onClick={() => setExploitsEnabled(!(draftExploits?.enabled ?? false))}
                    className={
                      "inline-flex min-h-11 sm:min-h-0 w-fit items-center gap-2 cursor-pointer transition-colors disabled:cursor-not-allowed disabled:opacity-50 " +
                      FOCUS
                    }
                    title="Let ReadyHai replay an exploit template against a finding to confirm it"
                  >
                    <span
                      className={`rh-dot ${draftExploits?.enabled ? "rh-dot--go" : ""}`}
                      aria-hidden="true"
                    />
                    <span
                      className={
                        CHIP +
                        (draftExploits?.enabled
                          ? " bg-rh-go/15 text-rh-go"
                          : " bg-rh-raised text-rh-muted")
                      }
                    >
                      {draftExploits?.enabled ? "exploitation enabled" : "exploitation disabled"}
                    </span>
                  </button>
                  <label className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs text-rh-muted">
                    Max probes per run
                    <input
                      type="number"
                      min={MAX_PROBES_MIN}
                      max={MAX_PROBES_MAX}
                      step={1}
                      className={INPUT + " w-24 tabular-nums"}
                      aria-label={`Max probes (${MAX_PROBES_MIN} to ${MAX_PROBES_MAX})`}
                      disabled={!doc.editable || !draftExploits}
                      value={draftExploits?.max_probes ?? EXPLOITS_DEFAULT.max_probes}
                      onChange={(e) => {
                        const next = Number(e.target.value);
                        if (Number.isFinite(next)) setExploitsMaxProbes(next);
                      }}
                    />
                    {/* The bound is 1..=100 and the server clamps to it, so the figure is a
                        count-vs-cap: the meter shows where the draft sits in that range. */}
                    <span
                      className="rh-bar w-24 sm:w-32"
                      role="presentation"
                      title={`${draftExploits?.max_probes ?? EXPLOITS_DEFAULT.max_probes} of ${MAX_PROBES_MAX} probes`}
                    >
                      <span
                        className="rh-bar__fill"
                        style={{
                          width: `${Math.min(
                            100,
                            (((draftExploits?.max_probes ?? EXPLOITS_DEFAULT.max_probes) - MAX_PROBES_MIN) /
                              (MAX_PROBES_MAX - MAX_PROBES_MIN)) *
                              100
                          )}%`,
                        }}
                      />
                    </span>
                  </label>
                </div>
                <p className={`${MUTED_NOTE} mt-2 min-w-0 max-w-prose`}>
                  Each Verify click replays one safe template against one finding and records the
                  verdict (verified / not reproducible / inconclusive) on the finding. Bounds:{" "}
                  {MAX_PROBES_MIN}&ndash;{MAX_PROBES_MAX} probes per run.
                </p>
              </Panel>
            )}

            {/* Section 2: Checks & plugins */}
            <Panel
              title="Checks & plugins"
              hint="Every known check and how it is decided today. Flip ids (or globs like plugin.*) into the draft; nothing is sent until Save."
            >
              {checksLoading && !checks ? (
                <Skeleton rows={4} />
              ) : checksError ? (
                <p role="alert" className="rh-rowmsg max-w-full min-w-0 overflow-wrap-anywhere">
                  {checksError}
                </p>
              ) : !checks || checks.length === 0 ? (
                <EmptyState
                  title="No checks reported by this server."
                  detail="This deployment returned an empty checks list, so there is nothing to toggle here."
                />
              ) : (
                /* Wide table: it scrolls inside this panel, never at page level (390px safe). */
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[640px] text-left text-xs">
                    <thead>
                      <tr className="border-b border-rh-line text-rh-muted">
                        <th className={TH}>Check</th>
                        <th className={TH}>Source</th>
                        <th className={TH}>Kinds</th>
                        <th className={TH}>Intrusive</th>
                        <th className={TH}>Effective</th>
                        <th className={TH}>Toggle</th>
                      </tr>
                    </thead>
                    <tbody>
                      {checks.map((c) => (
                        <tr key={c.id} className={`${ROW} align-top`}>
                          <td className={`${CELL} min-w-0`}>
                            <span className="block min-w-0 break-words font-medium text-rh-text">{c.title}</span>
                            <span className="block min-w-0 break-words font-mono text-rh-muted">{c.id}</span>
                          </td>
                          <td className={CELL}>
                            <span
                              className={`rh-type ${c.source === "plugin" ? "rh-type--info" : "rh-type--neutral"}`}
                            >
                              {c.source}
                            </span>
                          </td>
                          <td className={`${CELL} min-w-0 break-words text-rh-muted`}>{c.kinds.join(", ") || "—"}</td>
                          <td className={CELL}>
                            {c.intrusive ? (
                              <span className={`${CHIP} bg-rh-cond/15 text-rh-cond`}>intrusive</span>
                            ) : (
                              <span className="text-rh-muted">no</span>
                            )}
                          </td>
                          <td className={`${CELL} min-w-0`}>
                            <span className="inline-flex items-center gap-2">
                              <span
                                className={`rh-dot ${c.enabled ? "rh-dot--go" : "rh-dot--nogo"}`}
                                aria-hidden="true"
                              />
                              <span className={c.enabled ? "text-rh-go" : "text-rh-nogo"}>
                                {c.enabled ? "on" : "off"}
                              </span>
                            </span>
                            <span className="block min-w-0 break-words text-rh-muted">by {c.decided_by}</span>
                            {!c.enabled && c.reason && (
                              <span className="rh-rowmsg mt-0.5 max-w-full min-w-0 overflow-wrap-anywhere">{c.reason}</span>
                            )}
                          </td>
                          <td className={CELL}>
                            <select
                              aria-label={`Toggle for ${c.id}`}
                              value={draftToggles[c.id] ?? "auto"}
                              onChange={(e) => setToggle(c.id, e.target.value as TriState)}
                              disabled={busy}
                              className={`${INPUT} cursor-pointer`}
                            >
                              {TRI_STATES.map((v) => (
                                <option key={v} value={v}>
                                  {TRI_LABEL[v]}
                                </option>
                              ))}
                            </select>
                          </td>
                        </tr>
                      ))}
                      {customToggleIds.map((id) => (
                        <tr key={id} className={`${ROW} align-top`}>
                          <td className={`${CELL} min-w-0`}>
                            <span className="block min-w-0 break-words font-medium text-rh-text">
                              Custom entry
                              {/* Saffron marks selection/action, never a status: this is a neutral
                                  fact about the draft, so the chip stays quiet. */}
                              <span className={`${CHIP} ml-1 bg-rh-raised text-rh-muted`}>added</span>
                            </span>
                            <span className="block min-w-0 break-words font-mono text-rh-muted">{id}</span>
                          </td>
                          <td className={`${CELL} min-w-0 text-rh-muted`}>—</td>
                          <td className={`${CELL} min-w-0 text-rh-muted`}>—</td>
                          <td className={`${CELL} min-w-0 text-rh-muted`}>—</td>
                          <td className={`${CELL} min-w-0 break-words text-rh-muted`}>not matched yet</td>
                          <td className={CELL}>
                            <div className="flex items-center gap-1.5">
                              <select
                                aria-label={`Toggle for ${id}`}
                                value={draftToggles[id]}
                                onChange={(e) => setToggle(id, e.target.value as TriState)}
                                disabled={busy}
                                className={`${INPUT} cursor-pointer`}
                              >
                                {TRI_STATES.map((v) => (
                                  <option key={v} value={v}>
                                    {TRI_LABEL[v]}
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                onClick={() => removeToggle(id)}
                                disabled={busy}
                                aria-label={`Remove toggle for ${id}`}
                                title="Remove this draft entry"
                                className={`inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-sm border border-transparent p-1 text-rh-muted hover:bg-rh-raised hover:text-rh-nogo ${FOCUS}`}
                              >
                                ×
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <div className="mt-3 flex flex-col gap-1 border-t border-rh-line pt-3">
                <label htmlFor="settings-custom-toggle-id" className={FIELD_LABEL}>
                  Add custom toggle
                </label>
                <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
                  <input
                    id="settings-custom-toggle-id"
                    type="text"
                    value={customId}
                    onChange={(e) => {
                      setCustomId(e.target.value);
                      setCustomError(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addCustomToggle();
                      }
                    }}
                    placeholder="tool.nuclei or plugin.*"
                    spellCheck={false}
                    className={`${INPUT} min-w-0 w-full font-mono sm:w-64`}
                  />
                  <button type="button" onClick={addCustomToggle} disabled={busy} className={BTN_GHOST}>
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    Add
                  </button>
                </div>
                {customError ? (
                  <p role="alert" className="rh-rowmsg max-w-full min-w-0 overflow-wrap-anywhere">
                    {customError}
                  </p>
                ) : (
                  <p className={`${MUTED_NOTE} min-w-0 max-w-prose`}>
                    Globs like plugin.* are accepted here; the server validates the pattern on Save and
                    rejects invalid ones.
                  </p>
                )}
              </div>
            </Panel>

            <div className="flex items-start gap-2 text-xs text-rh-muted">
              <SlidersHorizontal className="mt-0.5 w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span className="min-w-0 break-words">Changes stay local until Save writes the whole document with PUT /api/settings.</span>
            </div>
          </div>
        ) : null}
        </div>
      </div>
    </div>
  );
}
