"use client";

import { Globe, Menu, Search } from "lucide-react";
import { useCachedApi } from "@/lib/cache";
import { pollIntervalMs, setPref, usePrefs } from "@/lib/prefs";
import type { ThemeMode } from "@/lib/prefs";
import { ApiTokenSettings } from "./ApiTokenSettings";
import { QuickToggles } from "./QuickToggles";
import { useState } from "react";

/**
 * The topbar. Since phase 1B the views live in the left rail (NavRail); this strip carries only
 * context and controls: the target chip (click = edit it where you launched), model status, and
 * the instant theme/motion toggles. `SaaSViewMode` stays exported here: it names the app's views,
 * not this component's tabs, and half the components import it from this module.
 */

export type SaaSViewMode =
  | "dashboard"
  | "studio"
  | "ui_ux"
  | "agent_history"
  | "scans_history"
  | "network_lab"
  | "vulns"
  | "toolbox"
  | "trends"
  | "settings";

interface HeaderProps {
  currentTarget: string;
  onTargetClick?: () => void;
  /** Phone width only: opens the off-canvas navigation drawer. Hidden when the rail is visible. */
  onOpenNav?: () => void;
  showNavButton?: boolean;
  /** Command palette trigger, so the shortcut is discoverable without reading the legend. */
  onOpenCommands?: () => void;
  /** "⌘" or "Ctrl" for the button's tooltip and printed hint. */
  modifierKey?: string;
}

// 44px on phones (WCAG 2.2.1 target size), the compact 32px square from 640px up.
const BTN =
  "rh-tactile inline-flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-[6px] border border-rh-line bg-rh-raised/40 text-rh-muted hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary sm:h-8 sm:w-8";

const THEME_ORDER: { id: ThemeMode; label: string }[] = [
  { id: "dark", label: "Dark" },
  { id: "light", label: "Light" },
  { id: "system", label: "Follow the system" },
];

function MoonIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z" />
    </svg>
  );
}
function SunIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </svg>
  );
}
function MonitorIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <rect x="2" y="4" width="20" height="13" rx="2" />
      <path d="M8 21h8M12 17v4" />
    </svg>
  );
}

const THEME_ICON: Record<ThemeMode, (p: { className?: string }) => React.ReactElement> = {
  dark: MoonIcon,
  light: SunIcon,
  system: MonitorIcon,
};

const MotionIcon = ({ paused }: { paused: boolean }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className="h-3.5 w-3.5" aria-hidden="true">
    <path d="M13 2 4 14h6l-1 8 9-12h-6l1-8Z" />
    {paused && <path d="M4 4l16 16" />}
  </svg>
);

export function Header({
  currentTarget,
  onTargetClick,
  onOpenNav,
  showNavButton = false,
  onOpenCommands,
  modifierKey = "Ctrl",
}: HeaderProps) {
  const prefs = usePrefs();
  const [statusOpen, setStatusOpen] = useState(false);

  const status = useCachedApi<{ model?: string; provider?: string; status?: string; latency_ms?: number }>(
    "/api/agent/status",
    { label: "Model status", pollMs: pollIntervalMs(prefs) ?? 15000 }
  );
  const modelStatus = status.data;
  const statusKnown = !!modelStatus?.status;
  const isOnline = modelStatus?.status === "online";
  const dotClass = !statusKnown
    ? "bg-rh-muted"
    : isOnline
      ? "bg-rh-go rh-live-ring [--rh-live-ring-color:var(--rh-go)]"
      : "bg-rh-cond";
  const latency = typeof modelStatus?.latency_ms === "number" ? `${modelStatus.latency_ms} ms` : "unknown";

  const themeIndex = THEME_ORDER.findIndex((t) => t.id === prefs.theme);
  const theme = THEME_ORDER[themeIndex] ?? THEME_ORDER[0];
  const ThemeIcon = THEME_ICON[theme.id];
  const nextTheme = () => setPref("theme", THEME_ORDER[(themeIndex + 1) % THEME_ORDER.length].id);

  return (
    <header className="rh-glass rh-specular sticky top-0 z-50 flex min-h-14 shrink-0 items-center justify-between gap-3 border-b border-rh-line px-3 pt-[env(safe-area-inset-top)] sm:px-4">
      {/* Phone-only affordances first: the drawer and the palette are how you get around one-handed. */}
      {showNavButton && onOpenNav ? (
        <button
          id="topbar-nav-toggle"
          type="button"
          onClick={onOpenNav}
          className={BTN}
          title="Open menu"
          aria-label="Open navigation menu"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>
      ) : null}
      {onOpenCommands ? (
        <button
          id="topbar-command-trigger"
          type="button"
          onClick={onOpenCommands}
          className={`${BTN} sm:w-auto sm:gap-1.5 sm:px-2`}
          title={`Command palette (${modifierKey} K)`}
          aria-label={`Command palette, keyboard shortcut ${modifierKey} K`}
        >
          <Search className="h-4 w-4 shrink-0" aria-hidden="true" />
          <kbd
            aria-hidden="true"
            className="hidden rounded border border-rh-line bg-rh-surface/70 px-1 py-px font-mono text-[10px] leading-none text-rh-muted sm:inline-flex"
          >
            {modifierKey} K
          </kbd>
        </button>
      ) : null}

      {/* Target chip: where you are. Click jumps to the Studio composer where targets are set. */}
      <button
        id="topbar-target-chip"
        type="button"
        onClick={onTargetClick}
        title={onTargetClick ? `Target: ${currentTarget || "not set"}. Click to change in Agent Studio.` : `Target: ${currentTarget || "not set"}`}
        className="rh-tactile flex min-h-11 min-w-0 max-w-[420px] cursor-pointer items-center gap-2 rounded-sm border border-rh-line bg-rh-raised px-2.5 text-xs hover:border-rh-line-strong hover:bg-rh-hover focus-visible:outline-2 focus-visible:outline-rh-primary sm:min-h-8"
      >
        <Globe className="h-3.5 w-3.5 shrink-0 text-rh-muted" aria-hidden="true" />
        <span className="shrink-0 text-rh-muted">Target</span>
        <span className="truncate font-mono text-rh-text">{currentTarget || "not set"}</span>
      </button>

      <div className="flex shrink-0 items-center gap-2">
        <div className="relative">
          <button
            id="topbar-model-chip"
            type="button"
            onClick={() => setStatusOpen((o) => !o)}
            title={`Model status: ${statusKnown ? modelStatus?.status : "unknown"}`}
            className="rh-tactile flex min-h-11 cursor-pointer items-center gap-2 rounded-sm border border-rh-line bg-rh-raised px-2.5 text-xs hover:border-rh-line-strong hover:bg-rh-hover focus-visible:outline-2 focus-visible:outline-rh-primary sm:min-h-8"
          >
            <span className={`h-2 w-2 shrink-0 rounded-full ${dotClass}`} aria-hidden="true" />
            <span className="hidden text-rh-text lg:inline">
              {statusKnown ? `Model ${modelStatus?.status}` : "Model status unknown"}
            </span>
            <span className="tnum hidden text-rh-muted xl:inline">{statusKnown ? latency : ""}</span>
          </button>
          {statusOpen && (
            <div className="rh-glass rh-specular rh-view-enter absolute right-0 top-full z-50 mt-1 w-64 rounded-md border border-rh-line p-2 text-xs shadow-lg">
              <p className="text-rh-muted">
                Model: <span className="font-mono text-rh-text">{modelStatus?.model ?? "unknown"}</span>
              </p>
              <p className="mt-1 text-rh-muted">
                Provider: <span className="font-mono text-rh-text">{modelStatus?.provider ?? "unknown"}</span>
              </p>
              <p className="mt-1 text-rh-muted">
                Status: <span className="text-rh-text">{modelStatus?.status ?? "unknown"}</span>
              </p>
            </div>
          )}
        </div>

        {/* Instant theme + motion toggles (spec: one click, no settings trip). `t` cycles theme. */}
        <button
          id="topbar-theme-toggle"
          type="button"
          className={BTN}
          onClick={nextTheme}
          title={`${theme.label} theme. Click or press t to change.`}
          aria-label={`Colour theme: ${theme.label}`}
        >
          <ThemeIcon className="h-3.5 w-3.5" />
        </button>
        <button
          id="topbar-motion-toggle"
          type="button"
          className={BTN}
          onClick={() => setPref("motion", !prefs.motion)}
          title={prefs.motion ? "Animations on. Click to pause them." : "Animations paused. Click to resume."}
          aria-label={`Animations ${prefs.motion ? "on" : "off"}`}
          aria-pressed={!prefs.motion}
        >
          <MotionIcon paused={!prefs.motion} />
        </button>
        <QuickToggles />
        <ApiTokenSettings />
      </div>
    </header>
  );
}
