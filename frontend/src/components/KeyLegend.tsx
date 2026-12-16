"use client";

/**
 * The key legend (FINALIST spec, blend from comp 04): a thin footer strip listing the keyboard keys
 * an operator can use, so the shortcuts are discoverable without a help page.
 *
 * Deliberately dumb. It holds no state, listens to no keydown events, and renders no popover — a
 * "?" card is out of scope for this pass, and binding the keys belongs to the shell that owns the
 * rail and the theme toggle. Hosts decide where and when to render it (the spec asks for it on data
 * views at >=1280px, as a `<div className="hidden xl:flex">`); every colour comes from a token, so it
 * follows the theme, accent and colour-blind verdict switches without knowing they exist.
 */

export interface KeyLegendItem {
  /** Keys to render as kbd chips. More than one chip reads as a sequence (e.g. "g" then "d"). */
  keys: string[];
  /** What the key does, as short as possible: it sits on one line. */
  action: string;
  /** Optional longer explanation for the native title tooltip. */
  detail?: string;
}

/**
 * The keys the revamp contract promises. A key is only listed once the shell binds it, so this list
 * is the source of truth to update when a shortcut lands or is removed.
 */
export const KEY_LEGEND_ITEMS: KeyLegendItem[] = [
  { keys: ["?"], action: "shortcuts", detail: "Open the shortcut list" },
  { keys: ["/"], action: "search", detail: "Focus the target search field" },
  { keys: ["b"], action: "rail", detail: "Collapse or expand the left navigation rail" },
  { keys: ["t"], action: "theme", detail: "Cycle dark, light and system" },
  { keys: ["g", "d"], action: "dashboard", detail: "Go to the Dashboard" },
  { keys: ["Esc"], action: "close", detail: "Close the open drawer, dialog or menu" },
];

/**
 * The palette row is platform-dependent (⌘ on macOS, Ctrl elsewhere), so it is not part of the
 * static list: a host that knows the visitor's platform asks for it and passes it in `extra`.
 * Hosts that do not know render the static list, which stays truthful without guessing.
 */
export function paletteLegendItem(modifier: string): KeyLegendItem {
  return { keys: [modifier, "K"], action: "commands", detail: "Open the command palette" };
}

interface KeyLegendProps {
  items?: KeyLegendItem[];
  className?: string;
  /** Leading label. Defaults to the one word that says what the strip is. */
  label?: string;
  /** Additional rows, appended after the defaults (used for the platform-specific palette key). */
  extra?: KeyLegendItem[];
}

export function KeyLegend({ items = KEY_LEGEND_ITEMS, className = "", label = "Keys", extra }: KeyLegendProps) {
  const all = extra && extra.length ? [...items, ...extra] : items;
  if (all.length === 0) return null;
  return (
    <footer className={`rh-keys ${className}`.trim()} aria-label="Keyboard shortcuts">
      <span className="rh-keys-item text-rh-faint">{label}</span>
      {all.map((item) => (
        <span key={`${item.keys.join("+")}-${item.action}`} className="rh-keys-item" title={item.detail}>
          {item.keys.map((key) => (
            <kbd key={key} className="rh-keys-key">
              {key}
            </kbd>
          ))}
          {item.action}
        </span>
      ))}
    </footer>
  );
}

export default KeyLegend;
