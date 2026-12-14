"use client";

import { useState, useRef, useEffect } from "react";
import {
  Activity,
  BookOpen,
  Bug,
  ChevronDown,
  Cpu,
  Globe,
  LayoutDashboard,
  LayoutTemplate,
  Settings,
  ShieldCheck,
  TrendingUp,
  Wrench,
} from "lucide-react";
import { useCachedApi } from "@/lib/cache";
import { pollIntervalMs, usePrefs } from "@/lib/prefs";
import { ApiTokenSettings } from "./ApiTokenSettings";
import { QuickToggles } from "./QuickToggles";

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
  activeView: SaaSViewMode;
  onViewChange: (view: SaaSViewMode) => void;
  scansCount?: number;
}

const PRIMARY_NAV_ITEMS: { id: string; view: SaaSViewMode; label: string; icon: typeof Cpu }[] = [
  { id: "nav-tab-dashboard", view: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "nav-tab-studio", view: "studio", label: "Agent studio", icon: Cpu },
  { id: "nav-tab-ui-ux", view: "ui_ux", label: "UI & UX", icon: LayoutTemplate },
  { id: "nav-tab-scans-history", view: "scans_history", label: "Scans", icon: ShieldCheck },
  { id: "nav-tab-vulns", view: "vulns", label: "Vulns", icon: Bug },
];

const MORE_NAV_ITEMS: { id: string; view: SaaSViewMode; label: string; icon: typeof Cpu }[] = [
  { id: "nav-tab-network-lab", view: "network_lab", label: "Network lab", icon: Activity },
  { id: "nav-tab-toolbox", view: "toolbox", label: "Toolbox", icon: Wrench },
  { id: "nav-tab-trends", view: "trends", label: "Fleet", icon: TrendingUp },
  { id: "nav-tab-settings", view: "settings", label: "Settings", icon: Settings },
];

export function Header({
  currentTarget,
  activeView,
  onViewChange,
  scansCount = 0,
}: HeaderProps) {
  const prefs = usePrefs();
  const [moreOpen, setMoreOpen] = useState(false);
  const moreRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!moreOpen) return;
    function onPointerDown(e: MouseEvent) {
      if (moreRef.current && !moreRef.current.contains(e.target as Node)) {
        setMoreOpen(false);
      }
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setMoreOpen(false);
    }
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [moreOpen]);

  const status = useCachedApi<{ model?: string; provider?: string; status?: string; latency_ms?: number }>(
    "/api/agent/status",
    { label: "Model status", pollMs: pollIntervalMs(prefs) ?? 15000 }
  );
  const modelStatus = status.data;

  const isOnline = modelStatus?.status === "online";
  const statusKnown = !!modelStatus?.status;
  const dotClass = !statusKnown ? "bg-rh-muted" : isOnline ? "bg-rh-go" : "bg-rh-cond";
  const latency = typeof modelStatus?.latency_ms === "number" ? ` · ${modelStatus.latency_ms} ms` : "";

  const activeMoreItem = MORE_NAV_ITEMS.find((item) => item.view === activeView);

  return (
    <header className="z-50 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-rh-line bg-rh-surface px-4">
      {/* Brand */}
      <div className="flex shrink-0 items-center gap-2.5">
        <span
          className="flex h-8 w-8 items-center justify-center overflow-hidden rounded-md border border-rh-line bg-rh-raised"
          aria-hidden="true"
        >
          <img src="/icon.svg" alt="ReadyHai Logo" className="h-7 w-7 object-contain" />
        </span>
        <div className="leading-tight">
          <span className="block text-base font-semibold text-rh-text">ReadyHai</span>
          <span className="hidden text-xs text-rh-muted sm:block">QA and release readiness</span>
        </div>
      </div>

      {/* Primary Views + More Dropdown */}
      <div className="flex h-full min-w-0 flex-1 items-stretch gap-1">
        <nav
          aria-label="Views"
          className="flex h-full min-w-0 items-stretch gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
        >
          {PRIMARY_NAV_ITEMS.map(({ id, view, label, icon: Icon }) => {
            const active = activeView === view;
            return (
              <button
                key={view}
                id={id}
                type="button"
                onClick={() => {
                  setMoreOpen(false);
                  onViewChange(view);
                }}
                aria-current={active ? "page" : undefined}
                title={label}
                className={`inline-flex shrink-0 cursor-pointer items-center gap-2 border-b-2 px-3 text-ui font-medium [--rh-focus-offset:-3px] ${
                  active
                    ? "border-rh-primary text-rh-text"
                    : "border-transparent text-rh-muted hover:bg-rh-raised hover:text-rh-text"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="max-md:sr-only">{label}</span>
                {view === "scans_history" && scansCount > 0 && (
                  <span className="rounded-sm bg-rh-primary/15 px-1.5 text-xs font-medium tabular-nums text-rh-primary">
                    {scansCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Secondary views dropdown (outside overflow-x-auto so the menu is never clipped) */}
        <div ref={moreRef} className="relative flex h-full shrink-0 items-stretch">
          <button
            id="nav-tab-more"
            type="button"
            aria-haspopup="menu"
            aria-expanded={moreOpen}
            onClick={() => setMoreOpen((o) => !o)}
            title="More tools and settings"
            className={`inline-flex cursor-pointer items-center gap-1.5 border-b-2 px-3 text-ui font-medium [--rh-focus-offset:-3px] ${
              activeMoreItem
                ? "border-rh-primary text-rh-text"
                : "border-transparent text-rh-muted hover:bg-rh-raised hover:text-rh-text"
            }`}
          >
            <span>{activeMoreItem ? activeMoreItem.label : "More"}</span>
            <ChevronDown
              className={`h-3.5 w-3.5 shrink-0 transition-transform ${moreOpen ? "rotate-180" : ""}`}
              aria-hidden="true"
            />
          </button>

          {moreOpen && (
            <div
              role="menu"
              aria-label="More views"
              className="absolute left-0 top-full z-50 mt-1 w-48 rounded-md border border-rh-line bg-rh-surface p-1 shadow-lg"
            >
              {MORE_NAV_ITEMS.map(({ id, view, label, icon: Icon }) => {
                const active = activeView === view;
                return (
                  <button
                    key={view}
                    id={id}
                    role="menuitem"
                    type="button"
                    onClick={() => {
                      setMoreOpen(false);
                      onViewChange(view);
                    }}
                    className={`flex w-full cursor-pointer items-center gap-2 rounded-sm px-2.5 py-2 text-left text-ui font-medium ${
                      active
                        ? "bg-rh-primary/15 text-rh-text"
                        : "text-rh-muted hover:bg-rh-raised hover:text-rh-text"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{label}</span>
                  </button>
                );
              })}
              <div className="my-1 border-t border-rh-line" role="separator" />
              <a
                id="nav-link-docs"
                role="menuitem"
                href="/docs"
                onClick={() => setMoreOpen(false)}
                className="flex w-full cursor-pointer items-center gap-2 rounded-sm px-2.5 py-2 text-left text-ui font-medium text-rh-muted hover:bg-rh-raised hover:text-rh-text"
              >
                <BookOpen className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Docs</span>
              </a>
            </div>
          )}
        </div>
      </div>

      {/* Context and settings */}
      <div className="flex shrink-0 items-center gap-2.5">
        <div className="hidden h-8 max-w-[260px] items-center gap-2 rounded-sm border border-rh-line bg-rh-raised px-2.5 text-xs 2xl:flex">
          <Globe className="h-3.5 w-3.5 shrink-0 text-rh-muted" aria-hidden="true" />
          <span className="text-rh-muted">Target</span>
          <span className="truncate font-mono text-rh-text" title={currentTarget}>
            {currentTarget || "not set"}
          </span>
        </div>

        <div
          className="hidden h-8 items-center gap-2 rounded-sm border border-rh-line bg-rh-raised px-2.5 text-xs md:flex"
          title={`Model status: ${statusKnown ? modelStatus?.status : "unknown"}`}
        >
          <span className={`h-2 w-2 shrink-0 rounded-full ${dotClass}`} aria-hidden="true" />
          <span className="hidden text-rh-text lg:inline">
            {statusKnown ? `Model ${modelStatus?.status}${latency}` : "Model status unknown"}
          </span>
          {modelStatus?.model && (
            <span className="hidden border-l border-rh-line pl-2 font-mono text-rh-muted lg:inline">
              {modelStatus.model}
              {modelStatus.provider ? ` · ${modelStatus.provider}` : ""}
            </span>
          )}
        </div>

        <QuickToggles />
        <ApiTokenSettings />
      </div>
    </header>
  );
}
