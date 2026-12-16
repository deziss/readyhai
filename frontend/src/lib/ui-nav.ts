"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  BookOpen,
  Bug,
  Cpu,
  History,
  LayoutDashboard,
  LayoutTemplate,
  Settings,
  ShieldCheck,
  TrendingUp,
  Wrench,
} from "lucide-react";
import type { SaaSViewMode } from "@/components/Header";

/**
 * Navigation model for the left rail (FINALIST spec: a persistent rail replaces the 5 tabs +
 * More menu). The model is data so the rail, the keyboard "g" chord and the tests all read one
 * source of truth. Order here is the rendered order; groups are the rail's section headers.
 */

export interface NavItem {
  view: SaaSViewMode;
  label: string;
  icon: LucideIcon;
  /** Letter typed after "g" to jump here (g then d -> Dashboard). */
  go?: string;
}

export interface NavGroup {
  id: "work" | "evidence" | "platform";
  label: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    id: "work",
    label: "Work",
    items: [
      { view: "dashboard", label: "Dashboard", icon: LayoutDashboard, go: "d" },
      { view: "studio", label: "Agent Studio", icon: Cpu, go: "s" },
      { view: "ui_ux", label: "UI & UX", icon: LayoutTemplate, go: "u" },
    ],
  },
  {
    id: "evidence",
    label: "Evidence",
    items: [
      { view: "agent_history", label: "Agent History", icon: History, go: "a" },
      { view: "scans_history", label: "Scans", icon: ShieldCheck, go: "c" },
      { view: "vulns", label: "Vulns", icon: Bug, go: "v" },
    ],
  },
  {
    id: "platform",
    label: "Platform",
    items: [
      { view: "network_lab", label: "Network Lab", icon: Activity, go: "n" },
      { view: "toolbox", label: "Toolbox", icon: Wrench, go: "k" },
      { view: "trends", label: "Fleet", icon: TrendingUp, go: "f" },
      { view: "settings", label: "Settings", icon: Settings, go: "z" },
    ],
  },
];

/** Flattened lookup used by the keyboard chord and the rail's active check. */
export const NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

/** The docs link sits below the groups; it leaves the app, so it is an anchor, not a view. */
export const NAV_DOCS = { href: "/docs", label: "Docs", icon: BookOpen } as const;

/* ------------------------------------------------------------------------ *
 * Rail collapsed state
 * ------------------------------------------------------------------------ */

/** Below this width the rail auto-collapses to icons; content is never squeezed instead. */
export const RAIL_EXPANDED_MIN_PX = 1024;

const NAV_STORAGE_KEY = "readyhai_nav_v1";

/*
 * Rail state lives in localStorage, which neither re-renders React nor notifies the tab that
 * wrote it. The hook reads a module-level mirror kept in sync by three paths: a lazy cold read,
 * the native `storage` event (other tabs) and our own event (this tab). A mirror rather than
 * direct reads, because localStorage may throw in a sandboxed iframe.
 */
const NAV_LOCAL_EVENT = "readyhai_nav_local";
let railMirror: boolean | null = null; // null = not yet read in this tab

function railRead(): boolean {
  if (railMirror === null) {
    try {
      railMirror = window.localStorage.getItem(NAV_STORAGE_KEY) === "collapsed";
    } catch {
      railMirror = false; // storage disabled: rail stays expanded this session
    }
  }
  return railMirror;
}

function railSubscribe(onStoreChange: () => void): () => void {
  // Cold read on subscribe mirrors what other tabs may have written since the last mount.
  // (useSyncExternalStore calls subscribe before reading the snapshot.)
  railMirror = null;
  const sync = () => {
    railMirror = null; // force a fresh read on the next snapshot
    onStoreChange();
  };
  window.addEventListener("storage", sync);
  window.addEventListener(NAV_LOCAL_EVENT, sync);
  return () => {
    window.removeEventListener("storage", sync);
    window.removeEventListener(NAV_LOCAL_EVENT, sync);
  };
}

function railWrite(collapsed: boolean) {
  railMirror = collapsed;
  try {
    window.localStorage.setItem(NAV_STORAGE_KEY, collapsed ? "collapsed" : "expanded");
  } catch {
    /* the in-memory mirror still drives this session */
  }
  window.dispatchEvent(new Event(NAV_LOCAL_EVENT));
}

export interface RailState {
  collapsed: boolean;
  toggle: () => void;
}

/**
 * Whether the rail is collapsed: an external store over localStorage, so server and first paint
 * agree ("expanded") without an effect writing state. The stored choice wins; a viewport
 * narrower than RAIL_EXPANDED_MIN_PX collapses regardless, and the choice returns when the
 * window widens. The shell (page) owns this instance and passes it to the rail and the `b`
 * shortcut, so exactly one hook backs both.
 */
export function useRailCollapsed(): RailState {
  const stored = useSyncExternalStore(railSubscribe, railRead, () => false);
  const narrow = useNarrowViewport();
  const toggle = useCallback(() => railWrite(!railRead()), []);
  return { collapsed: stored || narrow, toggle };
}

/** True while the viewport is below the rail's expanded breakpoint. */
export function useNarrowViewport(): boolean {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia(`(max-width: ${RAIL_EXPANDED_MIN_PX - 1}px)`);
    const sync = () => setNarrow(mq.matches);
    // matchMedia callbacks may fire during subscribe; scheduling keeps React happy in 19.
    const onChange = () => sync();
    sync();
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  return narrow;
}

/* ------------------------------------------------------------------------ *
 * Compact (phone) navigation
 * ------------------------------------------------------------------------ */

/**
 * Below this width the rail cannot afford to take layout space at all: 56px of a 390px screen is
 * an eighth of it. Under this breakpoint the rail becomes an off-canvas drawer opened from the
 * topbar; between this and RAIL_EXPANDED_MIN_PX it stays a visible 56px icon rail.
 */
export const RAIL_DRAWER_MAX_PX = 768;

/**
 * True while the viewport is phone-width, i.e. the rail must be a drawer. Mirrors
 * useNarrowViewport's shape: false on the server and first paint, updated by a matchMedia
 * listener, so nothing flickers on hydration.
 */
export function useCompactNav(): boolean {
  const [compact, setCompact] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia(`(max-width: ${RAIL_DRAWER_MAX_PX - 1}px)`);
    const sync = () => setCompact(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);
  return compact;
}

/** Whether a keydown comes from somewhere the operator is typing (shortcuts must stay silent). */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}
