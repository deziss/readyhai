/**
 * Roving-tabindex helpers for ARIA `grid` / `treegrid` widgets.
 *
 * A data grid must expose exactly ONE tab stop: the cell the user is "on". Every other
 * cell is `tabIndex -1` and is reached with the arrow keys instead of Tab. This module
 * owns the arithmetic (clamping, key → next cell) and the two DOM touches (find a cell,
 * activate a cell) so a view only has to keep a single `{ row, col }` piece of state.
 *
 * Framework-free on purpose: no React import, no state, no effects. Every function is a
 * pure computation over its arguments except `focusGridCell`/`activateGridCell`, which do
 * exactly one DOM action the caller asked for (they are called from keydown handlers, so
 * they never violate the `react-hooks/set-state-in-effect` rule of the views using them).
 */

/** Attribute that marks a focusable grid cell. Value is irrelevant, presence matters. */
export const GRID_CELL_ATTR = "data-grid-cell";
/** 0-based logical row index of a cell. */
export const GRID_ROW_ATTR = "data-grid-row";
/** 0-based logical column index of a cell. */
export const GRID_COL_ATTR = "data-grid-col";

/** The focused cell of a grid, as a logical (row, col) pair. 0-based. */
export interface GridPoint {
  row: number;
  col: number;
}

/** Shape of a grid: how many focusable rows and columns it currently has. */
export interface GridShape {
  /** Number of focusable data rows. 0 or less means "nothing to focus". */
  rows: number;
  /** Number of focusable columns. */
  cols: number;
  /** Rows PageUp/PageDown step by. Defaults to 8. */
  page?: number;
  /**
   * Is column `col` visible right now? A responsive grid renders every column in the DOM
   * and hides some with CSS below a breakpoint; focus must never land on a cell nobody
   * can see, so Left/Right step over those. Omit (or return true) to visit every column.
   */
  colVisible?: (col: number) => boolean;
}

/**
 * Is this element actually on screen? Uses the element's own window so it works in any
 * document. A stylesheet-driven `display: none` (the usual way a column is dropped below
 * a breakpoint) is what this detects; `visibility: hidden` counts as hidden too.
 */
export function isGridElementVisible(el: Element | null): boolean {
  if (!el) return false;
  const view = el.ownerDocument?.defaultView;
  if (!view || typeof view.getComputedStyle !== "function") return true;
  const style = view.getComputedStyle(el);
  return style.display !== "none" && style.visibility !== "hidden";
}

/** Rows moved by a single PageUp/PageDown. */
const DEFAULT_PAGE = 8;

/** Keys this helper understands. Anything else is left to the browser. */
const NAV_KEYS = new Set([
  "ArrowUp",
  "ArrowDown",
  "ArrowLeft",
  "ArrowRight",
  "Home",
  "End",
  "PageUp",
  "PageDown",
]);

/**
 * True for the elements whose keystrokes belong to the user, not to the grid: text
 * entry, editable selects and anything with contenteditable. A grid's keydown handler
 * must bail out for these so typing is never captured.
 */
export function isTextEntryTarget(target: EventTarget | null): boolean {
  if (!target || typeof (target as Element).tagName !== "string") return false;
  const el = target as HTMLElement;
  const tag = el.tagName.toUpperCase();
  if (tag === "TEXTAREA" || tag === "SELECT" || tag === "OPTION") return true;
  // isContentEditable is what browsers report; the attribute lookup keeps this working
  // in test environments without that property. contenteditable inherits, so look up the tree.
  const editableHost = el.closest<HTMLElement>("[contenteditable]");
  if (
    el.isContentEditable === true ||
    (editableHost !== null && editableHost.getAttribute("contenteditable") !== "false")
  ) {
    return true;
  }
  // A text-ish <input> owns every printable key and arrows (caret / native dropdown).
  if (tag === "INPUT") {
    const type = (el.getAttribute("type") ?? "text").toLowerCase();
    return !NON_TEXT_INPUT_TYPES.has(type);
  }
  return false;
}

/** Input types that behave like a button/checkbox rather than a text field. */
const NON_TEXT_INPUT_TYPES = new Set([
  "button",
  "checkbox",
  "radio",
  "submit",
  "reset",
  "range",
  "file",
  "color",
  "image",
]);

/** Clamped (row, col) for a grid shape. Degenerate shapes collapse to {0, 0}. */
export function clampGridPoint(point: GridPoint, shape: GridShape): GridPoint {
  const rows = Math.max(0, Math.trunc(shape.rows));
  const cols = Math.max(1, Math.trunc(shape.cols));
  const maxRow = Math.max(0, rows - 1);
  const row = Number.isFinite(point.row) ? Math.min(maxRow, Math.max(0, Math.trunc(point.row))) : 0;
  const col = Number.isFinite(point.col) ? Math.min(cols - 1, Math.max(0, Math.trunc(point.col))) : 0;
  return { row, col };
}

/**
 * tabIndex for one cell: the roving rule. `focus` should already be clamped to the
 * current shape, so shrinking the data set needs no extra bookkeeping.
 */
export function rovingTabIndex(point: GridPoint, focus: GridPoint): 0 | -1 {
  return point.row === focus.row && point.col === focus.col ? 0 : -1;
}

/**
 * The cell a keyboard navigation key moves to, or null when the key is not a grid
 * navigation key (caller leaves it to the browser). A returned point equal to `from`
 * means "handled, but already at the edge": the caller should swallow the key without
 * moving focus. Up/Down step rows, Left/Right step columns, Home/End go to the first/
 * last row, PageUp/PageDown jump by `shape.page` rows.
 */
export function nextGridPoint(key: string, from: GridPoint, shape: GridShape): GridPoint | null {
  if (!NAV_KEYS.has(key)) return null;
  const page = Math.max(1, Math.trunc(shape.page ?? DEFAULT_PAGE));
  const target: GridPoint = { row: from.row, col: from.col };
  switch (key) {
    case "ArrowUp":
      target.row = from.row - 1;
      break;
    case "ArrowDown":
      target.row = from.row + 1;
      break;
    case "ArrowLeft":
    case "ArrowRight": {
      // Step past columns the current breakpoint hides, in either direction, and stop at
      // the grid edge when nothing visible is left in that direction.
      const step = key === "ArrowRight" ? 1 : -1;
      const last = Math.max(0, Math.trunc(shape.rows) - 1);
      const visible = (col: number) => shape.colVisible?.(col) ?? true;
      let col = from.col;
      for (let i = 0; i < Math.max(1, Math.trunc(shape.cols)); i += 1) {
        const candidate = col + step;
        if (candidate < 0 || candidate > Math.max(0, Math.trunc(shape.cols) - 1)) break;
        col = candidate;
        if (visible(col)) break;
      }
      return clampGridPoint({ row: Math.min(Math.max(0, from.row), last), col }, shape);
    }
    case "Home":
      target.row = 0;
      break;
    case "End":
      target.row = Math.max(0, Math.trunc(shape.rows) - 1);
      break;
    case "PageUp":
      target.row = from.row - page;
      break;
    case "PageDown":
      target.row = from.row + page;
      break;
    default:
      return null;
  }
  return clampGridPoint(target, shape);
}

/**
 * Reads a cell's (row, col) off its data attributes, starting from any element or event
 * target. Null when the point is not inside a cell (or the target is not an element).
 */
export function gridPointFromElement(el: unknown, shape?: GridShape): GridPoint | null {
  const from = el as Element | null;
  if (!from || typeof from.closest !== "function") return null;
  const cell = from.closest(`[${GRID_CELL_ATTR}]`);
  if (!cell) return null;
  const row = Number(cell.getAttribute(GRID_ROW_ATTR));
  const col = Number(cell.getAttribute(GRID_COL_ATTR));
  if (!Number.isInteger(row) || !Number.isInteger(col)) return null;
  const point = { row, col };
  return shape ? clampGridPoint(point, shape) : point;
}

/** The focusable/clickable element a cell can operate on. [] when the cell has none. */
export function gridCellControls(cell: Element): HTMLElement[] {
  const selector = [
    "a[href]",
    "button",
    "input",
    "select",
    "textarea",
    "summary",
    "[role='button']",
    "[role='link']",
    "[role='checkbox']",
    "details",
  ].join(",");
  return Array.from(cell.querySelectorAll<HTMLElement>(selector)).filter(
    (el) =>
      !el.hasAttribute("disabled") &&
      el.getAttribute("aria-disabled") !== "true" &&
      el.getAttribute("aria-hidden") !== "true" &&
      !el.closest("[aria-hidden='true']")
  );
}

/**
 * Does this cell's main control need our help? A real button/anchor fires its click on
 * Space and Enter natively; a checkbox/radio only toggles on Space, and `details` only
 * toggles on Space, so a grid pressing Enter for them must click them by hand.
 */
export function gridCellNeedsManualActivation(el: Element): boolean {
  if (!(el instanceof HTMLElement)) return false;
  if (el.tagName.toUpperCase() === "INPUT") {
    const type = (el.getAttribute("type") ?? "text").toLowerCase();
    return type === "checkbox" || type === "radio";
  }
  return el.tagName.toUpperCase() === "DETAILS";
}

/**
 * Runs the primary action of one cell: the cell's own click handler when it has none of
 * its own controls, otherwise a synthetic click of its first enabled control. That is
 * exactly what a mouse click does, so keyboard triage cannot behave differently.
 *
 * `allowControl` lets the caller skip the synthetic click when the browser already did
 * it (the keydown landed on the control itself and the key is one it handles natively).
 * Returns true when something was activated, so the caller knows to preventDefault.
 */
export function activateGridCell(
  cell: HTMLElement,
  options: { allowControl?: boolean; fallback?: (cell: HTMLElement) => void } = {}
): boolean {
  const { allowControl = true, fallback } = options;
  if (!allowControl) return false;
  const control = gridCellControls(cell)[0];
  if (control) {
    control.click();
    return true;
  }
  if (fallback) {
    fallback(cell);
    return true;
  }
  return false;
}

/** Moves focus to the (row, col) cell of `container`. Returns the element, or null. */
export function focusGridCell(
  container: HTMLElement | null,
  row: number,
  col: number
): HTMLElement | null {
  if (!container) return null;
  const selector = `[${GRID_CELL_ATTR}][${GRID_ROW_ATTR}="${row}"][${GRID_COL_ATTR}="${col}"]`;
  const el = container.querySelector<HTMLElement>(selector);
  if (!el) return null;
  el.focus();
  return el;
}
