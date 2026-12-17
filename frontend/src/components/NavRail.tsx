"use client";

import { useEffect, useRef } from "react";
import { usePrefs, pollIntervalMs } from "@/lib/prefs";
import { useCachedApi } from "@/lib/cache";
import { CACHE_KEYS } from "@/lib/dashboard";
import { NAV_GROUPS, NAV_DOCS, type NavItem } from "@/lib/ui-nav";
import type { SaaSViewMode } from "./Header";
import type { VulnsResponse } from "./VulnsView";

/**
 * The left rail (FINALIST spec): 224px expanded, 56px icon rail collapsed, `b` toggles, the
 * choice persists, and a narrow viewport collapses it automatically. It replaces the tab bar and
 * the More menu, so every view is one click (or one `g` sequence) away at every width.
 *
 * Nav is `<aside>` + `<nav>` with `aria-current`, and collapsed items keep their label for
 * screen readers while showing it as a tooltip on hover. Badges come from the same cached
 * endpoints the views poll, so the rail never starts a second subscription to the same URL.
 */

interface NavRailProps {
  activeView: SaaSViewMode;
  onViewChange: (view: SaaSViewMode) => void;
  /** Icon-rail state; the page owns it so the `b` shortcut and the rail share one source. */
  collapsed: boolean;
  onToggleCollapsed: () => void;
  /** Running agent tasks: drives the Studio dot. Count only — the rail shows no titles. */
  runningAgentTasks?: number;
  /** Total scan records known to the page cache: the Scans badge. 0 hides it. */
  scansCount?: number;
  /**
   * Phone width: the rail leaves the layout entirely and slides in from the left as a drawer,
   * because 56px of a 390px screen is an eighth of it stolen from the data. False = normal rail.
   */
  asDrawer?: boolean;
  /** Only meaningful with asDrawer: whether the drawer is on screen. */
  drawerOpen?: boolean;
  /** Only meaningful with asDrawer: called by Escape, the close button and a row tap. */
  onCloseDrawer?: () => void;
}

// Height comes from .rh-nav-item (shared with the palette rows), which owns the 44px touch floor
// at phone width. Everything else stays a utility so the type-scale and density prefs apply.
const ITEM_BASE =
  "rh-nav-item rh-tactile relative flex w-full items-center gap-2.5 rounded-md px-2.5 text-ui font-medium text-rh-muted hover:bg-rh-raised hover:text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary [--rh-focus-offset:-2px]";

function Badge({ count, label }: { count: number; label: string }) {
  if (count <= 0) return null;
  return (
    <span
      className="tnum ml-auto rounded-sm bg-rh-primary/15 px-1.5 text-micro font-medium text-rh-primary"
      aria-label={`${count} ${label}`}
      title={`${count} ${label}`}
    >
      {count > 99 ? "99+" : count}
    </span>
  );
}

function NavButton({
  item,
  active,
  collapsed,
  onViewChange,
  trailing,
}: {
  item: NavItem;
  active: boolean;
  collapsed: boolean;
  onViewChange: (view: SaaSViewMode) => void;
  trailing?: React.ReactNode;
}) {
  const Icon = item.icon;
  return (
    <button
      id={`nav-rail-${item.view}`}
      type="button"
      onClick={() => onViewChange(item.view)}
      aria-current={active ? "page" : undefined}
      title={collapsed ? item.label : undefined}
      className={`${ITEM_BASE} ${active ? "bg-rh-primary/12 text-rh-text" : ""}`}
    >
      <span
        className={`absolute left-0 top-1/2 w-[3px] -translate-y-1/2 rounded-r-sm bg-rh-primary transition-all duration-150 ${
          active ? "h-4 opacity-100" : "h-0 opacity-0"
        }`}
        aria-hidden="true"
      />
      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
      {/* sr-only when collapsed: the accessible name survives, and the title carries the hint. */}
      <span className={`truncate ${collapsed ? "sr-only" : ""}`}>{item.label}</span>
      {!collapsed && trailing}
      {collapsed && trailing ? (
        // A badge must not vanish with the label: collapse it to a dot so the count still warns.
        <span className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-rh-primary" aria-hidden="true" />
      ) : null}
    </button>
  );
}

export function NavRail({
  activeView,
  onViewChange,
  collapsed,
  onToggleCollapsed,
  runningAgentTasks = 0,
  scansCount = 0,
  asDrawer = false,
  drawerOpen = false,
  onCloseDrawer,
}: NavRailProps) {
  const prefs = usePrefs();
  const pollMs = pollIntervalMs(prefs) ?? 30000;

  // Shared with Dashboard/Vulns/Scans through the request cache: one network call serves them all.
  const vulns = useCachedApi<VulnsResponse>(CACHE_KEYS.vulns, { label: "Nav badge: vulns", pollMs });
  const vulnsCount =
    vulns.data && Array.isArray(vulns.data.vulns)
      ? vulns.data.vulns.filter((v) => String(v.status).toLowerCase() === "open").length
      : 0;

  // A drawer is always labelled: the "collapse to icons" preference exists to save horizontal
  // space in the layout, and a drawer steals none, so honouring it here would hide the words.
  const collapsedEffective = asDrawer ? false : collapsed;

  // A drawer is a transient surface: Escape closes it, and opening moves the caret into it so
  // the arrow keys and typing reach the list instead of the page behind.
  const asideRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!asDrawer || !drawerOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.preventDefault();
        onCloseDrawer?.();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    const t = window.setTimeout(() => {
      asideRef.current?.querySelector<HTMLElement>("[id^='nav-rail-']")?.focus();
    }, 0);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      window.clearTimeout(t);
    };
  }, [asDrawer, drawerOpen, onCloseDrawer]);

  const trailingFor = (view: SaaSViewMode) => {
    if (view === "vulns") return <Badge count={vulnsCount} label="open findings" />;
    if (view === "scans_history") return <Badge count={scansCount} label="scans" />;
    if (view === "studio" && runningAgentTasks > 0)
      return (
        <span
          className="rh-live-ring ml-auto h-2 w-2 shrink-0 rounded-full bg-rh-cond [--rh-live-ring-color:var(--rh-cond)]"
          title="Agent is running"
          aria-label="Agent is running"
        />
      );
    return null;
  };

  return (
    <aside
      ref={asideRef}
      // Drawer mode: fixed overlay that slides in, never takes layout width. Hidden from the
      // a11y tree while closed so its links are not reachable behind the scrim.
      inert={asDrawer && !drawerOpen ? true : undefined}
      aria-hidden={asDrawer && !drawerOpen ? true : undefined}
      className={`z-40 flex flex-col border-r border-rh-line bg-rh-surface ${
        asDrawer
          ? `rh-drawer fixed inset-y-0 left-0 w-[min(18rem,86vw)] shadow-popover ${drawerOpen ? "rh-drawer--open" : ""}`
          : `shrink-0 transition-[width] duration-200 ease-out ${collapsed ? "w-[56px]" : "w-[224px]"}`
      }`}
      aria-label="Primary"
    >
      {/* Brand: mark only when collapsed, per the spec's icon rail. */}
      <div className={`flex h-14 shrink-0 items-center gap-2.5 border-b border-rh-line ${collapsedEffective ? "justify-center px-2" : "px-3"}`}>
        <span
          className="rh-specular flex h-8 w-8 shrink-0 items-center justify-center overflow-hidden rounded-md border border-rh-line bg-rh-raised transition-[border-color,box-shadow] duration-150 hover:border-rh-line-strong hover:shadow-[0_0_12px_color-mix(in_oklab,var(--rh-primary)_18%,transparent)]"
          aria-hidden="true"
        >
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/icon.svg" alt="" className="h-7 w-7 object-contain" />
        </span>
        {/* Always rendered; collapsed hides via sr-only. Conditional text nodes would mismatch
            on hydration when the stored rail state differs from the server-rendered default. */}
        <span className={`min-w-0 leading-tight ${collapsedEffective ? "sr-only" : ""}`}>
          <span className="block truncate text-lg font-bold tracking-tight text-rh-text">ReadyHai</span>
          <span className="block truncate text-[11px] font-medium text-rh-muted">QA and release readiness</span>
        </span>
      </div>

      <nav className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-2 py-3" aria-label="Views">
        {NAV_GROUPS.map((group) => (
          <div key={group.id} className="flex flex-col gap-0.5" role="group" aria-label={group.label}>
            <p
              className={`px-2.5 pb-1 text-micro font-semibold uppercase tracking-wide text-rh-faint ${collapsedEffective ? "sr-only" : ""}`}
            >
              {group.label}
            </p>
            {group.items.map((item) => (
              <NavButton
                key={item.view}
                item={item}
                active={activeView === item.view}
                collapsed={collapsedEffective}
                onViewChange={onViewChange}
                trailing={trailingFor(item.view)}
              />
            ))}
          </div>
        ))}

        {/* Docs leaves the app's routes, so it is an anchor like the old More-menu entry. */}
        <a
          id="nav-rail-docs"
          href={NAV_DOCS.href}
          title={collapsedEffective ? NAV_DOCS.label : undefined}
          className={`${ITEM_BASE} shrink-0 hover:text-rh-text`}
        >
          <NAV_DOCS.icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className={`truncate ${collapsedEffective ? "sr-only" : ""}`}>{NAV_DOCS.label}</span>
        </a>
      </nav>

      <div className="shrink-0 border-t border-rh-line p-2">
        <button
          id="nav-rail-toggle"
          type="button"
          onClick={asDrawer ? onCloseDrawer : onToggleCollapsed}
          title={asDrawer ? "Close menu" : collapsed ? "Expand sidebar (b)" : "Collapse sidebar (b)"}
          aria-label={asDrawer ? "Close menu" : collapsed ? "Expand sidebar" : "Collapse sidebar"}
          className={`${ITEM_BASE} rh-rail-toggle-icon ${collapsedEffective ? "justify-center" : ""}`}
        >
          {/* One icon, rotated: expand vs collapse is the same affordance flipped. */}
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            className={`h-4 w-4 shrink-0 transition-transform duration-200 ${collapsed ? "rotate-180" : ""}`}
            aria-hidden="true"
          >
            <rect x="3" y="4" width="18" height="16" rx="2" />
            <path d="M9 4v16" />
            <path d="M16 9l-3 3 3 3" />
          </svg>
          <span className={`truncate ${collapsed ? "sr-only" : ""}`}>Collapse</span>
        </button>
      </div>
    </aside>
  );
}

export default NavRail;
