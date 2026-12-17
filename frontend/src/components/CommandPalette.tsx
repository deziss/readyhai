"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { NAV_ITEMS, NAV_DOCS, type NavItem } from "@/lib/ui-nav";
import { PREF_CHOICES, setPref, usePrefs, type Prefs } from "@/lib/prefs";
import { COMMAND_GLYPH, platformModifier } from "@/lib/platform";
import type { SaaSViewMode } from "./Header";

/*
 * Command palette (FINALIST phase 4). Built on a native <dialog>: the browser owns the focus
 * trap and Esc, which is what an app that adds no dependencies should spend its palette budget
 * on. Research behind the shape (Linear's command menu, Chrome DevTools' command menu): group by
 * INTENT rather than one flat list, show recents when the query is empty, and print the shortcut
 * on the row so the palette is also how the shortcuts get discovered.
 *
 * Every action here is a real shipped affordance: the nav model, the keyboard chords, or a
 * preference the Settings view exposes. Nothing in this file invents a capability.
 */

// The palette's own shortcut label; the legend reads the same helper so the two agree.
const MOD = COMMAND_GLYPH;

/**
 * Subsequence fuzzy match, scored so that word starts and prefixes beat mid-word hits. Returns
 * null when the query does not match. No dependency, no regex building from user input.
 */
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.trim().toLowerCase();
  if (!q) return 0;
  const t = text.toLowerCase();
  const exact = t.indexOf(q);
  if (exact === 0) return 1000 - t.length; // prefix of the label is the strongest hit
  if (exact > 0) return 600 - exact - t.length * 0.1;

  // subsequence pass: characters of q in order, bonus for matching at a word start
  let score = 0;
  let from = 0;
  for (const ch of q) {
    const idx = t.indexOf(ch, from);
    if (idx === -1) return null;
    const wordStart = idx === 0 || /[\s/&_-]/.test(t[idx - 1]);
    score += wordStart ? 12 : 4;
    from = idx + 1;
  }
  return score - t.length * 0.05;
}

export interface PaletteItem {
  id: string;
  label: string;
  /** Extra words that should match but are not shown: "vulns" matches "findings", "sast". */
  keywords?: string;
  group: PaletteGroup;
  /** Printed on the right: a shortcut, or the value this item selects. */
  hint?: string;
  /** For preference items: the currently stored value, so the row can say "current". */
  currentWhen?: (prefs: Prefs) => boolean;
  run: (ctx: PaletteContext) => void;
}

export interface PaletteContext {
  goTo: (view: SaaSViewMode) => void;
  /** Studio + focus the composer's target field, the same thing `/` does. */
  focusTarget: () => void;
  toggleRail: () => void;
  showShortcuts: () => void;
  printReport: () => void;
}

type PaletteGroup = "recent" | "go" | "appearance" | "actions";

const GROUP_LABEL: Record<PaletteGroup, string> = {
  recent: "Recent",
  go: "Go to",
  appearance: "Appearance",
  actions: "Actions",
};

/** Search terms that are not the nav label but name the same destination. */
const GROUP_KEYWORDS: Record<SaaSViewMode, string> = {
  dashboard: "gate release readiness overview home summary",
  studio: "agent run qa compose target scan execute pentest",
  ui_ux: "ui ux audit frontend playwright visual accessibility",
  agent_history: "runs history logs replays evidence",
  scans_history: "scans sast static sessions repository audits",
  vulns: "findings defects cve triage severity bugs",
  network_lab: "network probes regress deep audit curl regions pr gate",
  toolbox: "tools sources repos install exploitation scanning recon",
  trends: "fleet trends score history comparison targets portfolio",
  settings: "preferences settings api token rbac checks appearance cache",
};

const GO_ITEMS: PaletteItem[] = NAV_ITEMS.map((item: NavItem) => ({
  id: `go:${item.view}`,
  label: item.label,
  keywords: GROUP_KEYWORDS[item.view],
  group: "go",
  hint: item.go ? `g ${item.go}` : undefined,
  run: (ctx) => ctx.goTo(item.view),
}));

const APPEARANCE_ITEMS: PaletteItem[] = [
  ...PREF_CHOICES.theme.map((theme) => ({
    id: `theme:${theme}`,
    label: `${theme[0].toUpperCase()}${theme.slice(1)} theme`,
    keywords: theme === "system" ? "match os automatic follows" : "appearance colours",
    group: "appearance" as const,
    hint: theme === "dark" ? "t" : undefined,
    currentWhen: (p: Prefs) => p.theme === theme,
    run: () => setPref("theme", theme),
  })),
  {
    id: "motion:toggle",
    label: "Animations on",
    keywords: "motion reduce movement accessibility",
    group: "appearance",
    currentWhen: (p) => p.motion,
    run: () => setPref("motion", true),
  },
  {
    id: "motion:off",
    label: "Animations off",
    keywords: "motion reduce movement accessibility reduced",
    group: "appearance",
    currentWhen: (p) => !p.motion,
    run: () => setPref("motion", false),
  },
  ...PREF_CHOICES.density.map((density) => ({
    id: `density:${density}`,
    label: `${density[0].toUpperCase()}${density.slice(1)} rows`,
    keywords: "density spacing compact comfortable table rows",
    group: "appearance" as const,
    currentWhen: (p: Prefs) => p.density === density,
    run: () => setPref("density", density),
  })),
  ...PREF_CHOICES.verdictPalette.map((palette) => ({
    id: `verdicts:${palette}`,
    label: palette === "cb_safe" ? "Colour-blind safe verdicts" : "Standard verdict colours",
    keywords: "colour color blind safe palette verdicts red green deuteranopia",
    group: "appearance" as const,
    currentWhen: (p: Prefs) => p.verdictPalette === palette,
    run: () => setPref("verdictPalette", palette),
  })),
];

const ACTION_ITEMS: PaletteItem[] = [
  {
    id: "action:target",
    label: "Change scan target",
    keywords: "search url site focus composer new",
    group: "actions",
    hint: "/",
    run: (ctx) => ctx.focusTarget(),
  },
  {
    id: "action:docs",
    label: NAV_DOCS.label,
    keywords: "documentation help manual reference",
    group: "actions",
    hint: "/docs",
    run: () => {
      window.location.href = NAV_DOCS.href;
    },
  },
  {
    id: "action:shortcuts",
    label: "Keyboard shortcuts",
    keywords: "help keys legend list",
    group: "actions",
    hint: "?",
    run: (ctx) => ctx.showShortcuts(),
  },
  {
    id: "action:rail",
    label: "Collapse or expand the navigation rail",
    keywords: "sidebar nav hide show",
    group: "actions",
    hint: "b",
    run: (ctx) => ctx.toggleRail(),
  },
  {
    id: "action:print",
    label: "Print the readiness report",
    keywords: "pdf export save report print page",
    group: "actions",
    run: (ctx) => ctx.printReport(),
  },
  {
    id: "action:settings",
    label: "Open Settings",
    keywords: "api token rbac checks preferences",
    group: "actions",
    hint: "g z",
    run: (ctx) => ctx.goTo("settings"),
  },
];

export const PALETTE_ITEMS: PaletteItem[] = [...GO_ITEMS, ...APPEARANCE_ITEMS, ...ACTION_ITEMS];

/* ------------------------------------------------------------------------ *
 * Recents: the palette's empty state, kept in localStorage like the rail state.
 * ------------------------------------------------------------------------ */

const RECENTS_KEY = "readyhai_palette_recent_v1";

function recentsRead(): string[] {
  try {
    const raw = window.localStorage.getItem(RECENTS_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((id): id is string => typeof id === "string").slice(0, 5);
  } catch {
    return []; // storage disabled or corrupt: the palette works without recents
  }
}

function recentsWrite(ids: string[]) {
  try {
    window.localStorage.setItem(RECENTS_KEY, JSON.stringify(ids.slice(0, 5)));
  } catch {
    /* recents are a convenience; losing them changes nothing else */
  }
}

/* ------------------------------------------------------------------------ *
 * Component
 * ------------------------------------------------------------------------ */

interface CommandPaletteProps {
  onClose: () => void;
  ctx: PaletteContext;
}

export function CommandPalette({ onClose, ctx }: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const prefs = usePrefs();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [recents, setRecents] = useState<string[]>([]);
  // "Current value" markers and the platform key label can only be decided in the browser, so
  // they are withheld from the server render and revealed after mount. The modifier label is a
  // plain boolean because its two possible strings differ; keeping it out of SSR avoids the
  // hydration mismatch the same way the rail's narrow-viewport flag does.
  const [mounted, setMounted] = useState(false);
  const [mod, setMod] = useState(MOD);

  useEffect(() => {
    // Deferred by a task: a synchronous setState in an effect body cascades.
    const t = window.setTimeout(() => {
      setMounted(true);
      setMod(platformModifier(navigator.userAgent));
      setRecents(recentsRead());
    }, 0);
    return () => window.clearTimeout(t);
  }, []);

  // Native <dialog>: showModal() owns the focus trap, the top layer and the backdrop. Escape
  // fires cancel, which we forward to onClose so a single path closes the palette.
  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (typeof el.showModal === "function") el.showModal();
    else el.setAttribute("open", ""); // engines without showModal: still an open container
    inputRef.current?.focus();
  }, []);

  const results = useMemo(() => {
    const scored = PALETTE_ITEMS.map((item) => {
      const haystack = `${item.label} ${item.keywords ?? ""}`;
      return { item, score: fuzzyScore(query, haystack) };
    }).filter((r): r is { item: PaletteItem; score: number } => r.score !== null);

    if (query.trim()) {
      scored.sort((a, b) => b.score - a.score || a.item.label.localeCompare(b.item.label));
      return scored.map((r) => r.item);
    }
    // Empty query: recents first (the point of frecency), then definition order within group.
    const recentItems = recents
      .map((id) => PALETTE_ITEMS.find((i) => i.id === id))
      .filter((i): i is PaletteItem => Boolean(i));
    const rest = PALETTE_ITEMS.filter((i) => !recents.includes(i.id));
    return [...recentItems, ...rest];
  }, [query, recents]);

  // The cursor is clamped where it is READ rather than corrected in an effect: filtering can
  // shrink the list under the highlight, and a derived index says so without a second render.
  const activeIndexSafe = results.length === 0 ? 0 : Math.min(activeIndex, results.length - 1);

  const runItem = useCallback(
    (item: PaletteItem) => {
      recentsWrite([item.id, ...recents.filter((id) => id !== item.id)]);
      onClose();
      // Let the dialog finish closing before an action navigates or prints, so the close
      // animation and any focus restore are not interrupted.
      window.setTimeout(() => item.run(ctx), 0);
    },
    [ctx, onClose, recents],
  );

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key === "ArrowDown" || (e.key === "n" && e.ctrlKey)) {
      e.preventDefault();
      setActiveIndex((i) => (results.length ? (i + 1) % results.length : 0));
      scrollActiveIntoView();
    } else if (e.key === "ArrowUp" || (e.key === "p" && e.ctrlKey)) {
      e.preventDefault();
      setActiveIndex((i) => (results.length ? (i - 1 + results.length) % results.length : 0));
      scrollActiveIntoView();
    } else if (e.key === "Home") {
      e.preventDefault();
      setActiveIndex(0);
      scrollActiveIntoView();
    } else if (e.key === "End") {
      e.preventDefault();
      setActiveIndex(Math.max(0, results.length - 1));
      scrollActiveIntoView();
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = results[activeIndexSafe];
      if (item) runItem(item);
    }
    // Esc is intentionally absent: <dialog> closes itself and the close event calls onClose.
  }

  function scrollActiveIntoView() {
    // After the index state commits; reading the DOM during the handler would see the old row.
    window.setTimeout(() => {
      listRef.current
        ?.querySelector<HTMLElement>('[data-active="true"]')
        ?.scrollIntoView({ block: "nearest" });
    }, 0);
  }

  // Group runs of the same group so the list reads as sections, like DevTools' menu. The
  // leading recents form one "Recent" section even though each item belongs to another group.
  const trimmed = query.trim();
  const groupOf = (item: PaletteItem, index: number): PaletteGroup =>
    !trimmed && index < recents.length ? "recent" : item.group;
  const rows: { item: PaletteItem; index: number; firstOfGroup: boolean; group: PaletteGroup }[] = [];
  results.forEach((item, index) => {
    const group = groupOf(item, index);
    const prevGroup = index > 0 ? groupOf(results[index - 1], index - 1) : undefined;
    rows.push({ item, index, firstOfGroup: group !== prevGroup, group });
  });

  return (
    <dialog
      ref={dialogRef}
      // The dialog's accessible name: aria-modal is already implied by showModal().
      aria-label="Command palette"
      id="command-palette"
      data-testid="command-palette"
      className="rh-palette flex flex-col items-center justify-end sm:justify-center"
      // Escape closes the dialog natively, so cancel is forwarded instead of handled twice.
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      // Backdrop dismiss: only when the pointer lands on the scrim itself, never on the panel.
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="rh-glass rh-specular rh-view-enter flex max-h-[75dvh] w-full max-w-xl flex-col overflow-hidden rounded-lg border border-rh-line shadow-popover"
        onKeyDown={onKeyDown}
      >
        <div className="flex shrink-0 items-center gap-2 border-b border-rh-line px-3">
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            className="h-4 w-4 shrink-0 text-rh-faint"
            aria-hidden="true"
          >
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.6-3.6" />
          </svg>
          <input
            ref={inputRef}
            id="command-palette-input"
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls="command-palette-list"
            aria-activedescendant={results[activeIndexSafe] ? `palette-opt-${results[activeIndexSafe].id}` : undefined}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            placeholder="Jump to a view, run or setting…"
            aria-label="Command palette search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            className="min-h-11 w-full min-w-0 bg-transparent py-3 text-[16px] text-rh-text placeholder:text-rh-faint focus:outline-none sm:text-ui"
          />
          <kbd className="rh-keys-key hidden shrink-0 sm:inline">Esc</kbd>
        </div>

        <div id="command-palette-list" ref={listRef} role="listbox" aria-label="Commands" className="min-h-0 flex-1 overflow-y-auto p-2">
          {results.length === 0 ? (
            <p className="px-2 py-6 text-center text-ui text-rh-muted">
              No view, run or setting matches “{query.trim()}”.
            </p>
          ) : (
            rows.map(({ item, index, firstOfGroup, group }) => {
              const active = index === activeIndexSafe;
              const isCurrent = mounted && item.currentWhen?.(prefs) === true;
              const hint = item.hint?.replace(MOD, mod);
              return (
                <div key={item.id}>
                  {firstOfGroup ? (
                    <p className="rh-eyebrow px-2 pb-1 pt-3" role="presentation">
                      {GROUP_LABEL[group]}
                    </p>
                  ) : null}
                  <button
                    type="button"
                    id={`palette-opt-${item.id}`}
                    role="option"
                    aria-selected={active}
                    data-active={active ? "true" : "false"}
                    data-testid={`palette-item-${item.id}`}
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => runItem(item)}
                    className={`rh-nav-item rh-lift rh-tactile rounded-md px-2.5 text-ui font-medium text-rh-text ${active ? "bg-rh-primary/12" : "hover:bg-rh-raised"}`}
                  >
                    <span className="min-w-0 flex-1 truncate">{item.label}</span>
                    {isCurrent ? (
                      <span className="rh-dot rh-dot--go shrink-0" title="Current" aria-hidden="true" />
                    ) : item.currentWhen ? (
                      <span className="sr-only">not current</span>
                    ) : null}
                    {hint ? <kbd className="rh-keys-key shrink-0">{hint}</kbd> : null}
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="rh-keys shrink-0 items-center border-t border-rh-line px-3 py-2 text-micro text-rh-faint">
          <span className="rh-keys-item">
            <kbd className="rh-keys-key">↑</kbd>
            <kbd className="rh-keys-key">↓</kbd>
            move
          </span>
          <span className="rh-keys-item">
            <kbd className="rh-keys-key">Enter</kbd>
            open
          </span>
          <span className="rh-keys-item ml-auto">
            <kbd className="rh-keys-key">{mod}</kbd>
            <kbd className="rh-keys-key">K</kbd>
            to reopen
          </span>
        </div>
      </div>
    </dialog>
  );
}

export default CommandPalette;
