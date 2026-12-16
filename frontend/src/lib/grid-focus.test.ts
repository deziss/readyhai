import { describe, expect, it, vi } from "vitest";
import type { GridShape } from "./grid-focus";
import {
  activateGridCell,
  clampGridPoint,
  focusGridCell,
  gridCellControls,
  isGridElementVisible,
  gridCellNeedsManualActivation,
  gridPointFromElement,
  GRID_CELL_ATTR,
  GRID_COL_ATTR,
  GRID_ROW_ATTR,
  isTextEntryTarget,
  nextGridPoint,
  rovingTabIndex,
} from "./grid-focus";

const SHAPE = { rows: 3, cols: 4 };

/** Builds a container that looks like a rendered grid: 3 rows x 4 focusable cells. */
function buildGrid(rows = 3, cols = 4, opts: { buttons?: boolean } = {}): HTMLElement {
  const host = document.createElement("div");
  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) {
      const cell = document.createElement("div");
      cell.tabIndex = r === 0 && c === 0 ? 0 : -1;
      cell.setAttribute(GRID_CELL_ATTR, "true");
      cell.setAttribute(GRID_ROW_ATTR, String(r));
      cell.setAttribute(GRID_COL_ATTR, String(c));
      const label = document.createElement("span");
      label.textContent = `r${r}c${c}`;
      cell.append(label);
      if (opts.buttons && c === cols - 1) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.textContent = `action-${r}-${c}`;
        cell.append(btn);
      }
      host.append(cell);
    }
  }
  document.body.append(host);
  return host;
}

describe("clampGridPoint", () => {
  it("clamps to the last row/column and floors at 0", () => {
    expect(clampGridPoint({ row: 99, col: 99 }, SHAPE)).toEqual({ row: 2, col: 3 });
    expect(clampGridPoint({ row: -4, col: -4 }, SHAPE)).toEqual({ row: 0, col: 0 });
    expect(clampGridPoint({ row: 1.7, col: 2.2 }, SHAPE)).toEqual({ row: 1, col: 2 });
  });

  it("survives a grid with no rows (collapse to 0,0) and never returns a negative column", () => {
    expect(clampGridPoint({ row: 5, col: 5 }, { rows: 0, cols: 4 })).toEqual({ row: 0, col: 3 });
    expect(clampGridPoint({ row: 5, col: 5 }, { rows: 0, cols: 0 })).toEqual({ row: 0, col: 0 });
    expect(clampGridPoint({ row: NaN, col: NaN }, SHAPE)).toEqual({ row: 0, col: 0 });
  });
});

describe("rovingTabIndex", () => {
  it("gives exactly one cell of a row set tabIndex 0", () => {
    const focus = { row: 1, col: 2 };
    const tabs = [0, 1, 2].flatMap((row) =>
      [0, 1, 2, 3].map((col) => ({ p: { row, col }, t: rovingTabIndex({ row, col }, focus) }))
    );
    expect(tabs.filter((c) => c.t === 0)).toHaveLength(1);
    expect(tabs.find((c) => c.p.row === 1 && c.p.col === 2)!.t).toBe(0);
    expect(tabs.filter((c) => c.t === -1)).toHaveLength(11);
  });
});

describe("nextGridPoint", () => {
  it("steps rows with ArrowUp/ArrowDown and columns with ArrowLeft/ArrowRight", () => {
    expect(nextGridPoint("ArrowDown", { row: 0, col: 1 }, SHAPE)).toEqual({ row: 1, col: 1 });
    expect(nextGridPoint("ArrowUp", { row: 2, col: 1 }, SHAPE)).toEqual({ row: 1, col: 1 });
    expect(nextGridPoint("ArrowRight", { row: 1, col: 1 }, SHAPE)).toEqual({ row: 1, col: 2 });
    expect(nextGridPoint("ArrowLeft", { row: 1, col: 1 }, SHAPE)).toEqual({ row: 1, col: 0 });
  });

  it("Home/End jump to the first/last row and PageUp/PageDown step by the page size", () => {
    expect(nextGridPoint("Home", { row: 2, col: 3 }, SHAPE)).toEqual({ row: 0, col: 3 });
    expect(nextGridPoint("End", { row: 0, col: 3 }, SHAPE)).toEqual({ row: 2, col: 3 });
    expect(nextGridPoint("PageDown", { row: 0, col: 0 }, { ...SHAPE, rows: 30 })).toEqual({
      row: 8,
      col: 0,
    });
    expect(nextGridPoint("PageUp", { row: 8, col: 0 }, { ...SHAPE, rows: 30, page: 3 })).toEqual({
      row: 5,
      col: 0,
    });
  });

  it("clamps at the edges and leaves the point unchanged there", () => {
    expect(nextGridPoint("ArrowDown", { row: 2, col: 0 }, SHAPE)).toEqual({ row: 2, col: 0 });
    expect(nextGridPoint("ArrowRight", { row: 0, col: 3 }, SHAPE)).toEqual({ row: 0, col: 3 });
    expect(nextGridPoint("PageDown", { row: 2, col: 0 }, SHAPE)).toEqual({ row: 2, col: 0 });
  });

  it("steps over columns the current breakpoint hides (colVisible)", () => {
    // Columns 4..7 are `hidden lg:table-cell` at phone width, so the visible set is
    // 0,1,2,3,8,9,10,11. Left/Right jump the gap instead of landing on a hidden cell.
    const narrow: GridShape = { ...SHAPE, cols: 12, colVisible: (c) => !(c >= 4 && c <= 7) };
    expect(nextGridPoint("ArrowRight", { row: 0, col: 3 }, narrow)).toEqual({ row: 0, col: 8 });
    expect(nextGridPoint("ArrowLeft", { row: 0, col: 8 }, narrow)).toEqual({ row: 0, col: 3 });
    // Adjacent visible columns still step by one.
    expect(nextGridPoint("ArrowRight", { row: 0, col: 8 }, narrow)).toEqual({ row: 0, col: 9 });
    expect(nextGridPoint("ArrowLeft", { row: 0, col: 11 }, narrow)).toEqual({ row: 0, col: 10 });
    // Clamped at the edges: nothing visible exists beyond them.
    expect(nextGridPoint("ArrowLeft", { row: 0, col: 0 }, narrow)).toEqual({ row: 0, col: 0 });
    expect(nextGridPoint("ArrowRight", { row: 0, col: 11 }, narrow)).toEqual({ row: 0, col: 11 });
    // Horizontal stepping never changes the row.
    expect(nextGridPoint("ArrowRight", { row: 2, col: 3 }, narrow)).toEqual({ row: 2, col: 8 });
  });

  it("without colVisible every column is steppable (wide layout)", () => {
    const wide: GridShape = { rows: 3, cols: 12 };
    expect(nextGridPoint("ArrowRight", { row: 0, col: 3 }, wide)).toEqual({ row: 0, col: 4 });
    expect(nextGridPoint("ArrowLeft", { row: 0, col: 8 }, wide)).toEqual({ row: 0, col: 7 });
  });

  it("returns null for keys the grid must not steal", () => {
    for (const key of ["a", "Enter", " ", "Tab", "Escape", "Shift", "F12"]) {
      expect(nextGridPoint(key, { row: 1, col: 1 }, SHAPE)).toBeNull();
    }
  });
});

describe("isTextEntryTarget", () => {
  it("protects text inputs, textareas and contenteditable nodes", () => {
    const input = document.createElement("input");
    const textarea = document.createElement("textarea");
    const editable = document.createElement("div");
    // Browsers reflect the contentEditable IDL property onto the attribute; jsdom does
    // not, so set the attribute (which is what the helper's fallback reads).
    editable.setAttribute("contenteditable", "true");
    const nested = document.createElement("span");
    editable.append(nested);
    const host = document.createElement("div");
    host.append(editable);
    document.body.append(host);
    const select = document.createElement("select");
    expect(isTextEntryTarget(input)).toBe(true);
    expect(isTextEntryTarget(textarea)).toBe(true);
    expect(isTextEntryTarget(editable)).toBe(true);
    // Inherited: a caret inside a contenteditable subtree is still text entry.
    expect(isTextEntryTarget(nested)).toBe(true);
    expect(isTextEntryTarget(select)).toBe(true);
    expect(isTextEntryTarget(host)).toBe(false);
    host.remove();
  });

  it("does not treat a checkbox or a button as text entry", () => {
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    const button = document.createElement("button");
    expect(isTextEntryTarget(checkbox)).toBe(false);
    expect(isTextEntryTarget(button)).toBe(false);
    expect(isTextEntryTarget(document.body)).toBe(false);
    expect(isTextEntryTarget(null)).toBe(false);
  });
});

describe("gridPointFromElement", () => {
  it("reads the logical point off the nearest cell, from a descendant too", () => {
    const host = buildGrid();
    const cell = host.querySelector(`[${GRID_ROW_ATTR}="2"][${GRID_COL_ATTR}="1"]`)!;
    expect(gridPointFromElement(cell)).toEqual({ row: 2, col: 1 });
    expect(gridPointFromElement(cell.firstElementChild)).toEqual({ row: 2, col: 1 });
    expect(gridPointFromElement(document.body)).toBeNull();
    host.remove();
  });

  it("clamps a stale point when a shape is passed", () => {
    const host = buildGrid();
    const cell = host.querySelector(`[${GRID_ROW_ATTR}="2"]`)!;
    cell.setAttribute(GRID_ROW_ATTR, "50");
    expect(gridPointFromElement(cell, { rows: 3, cols: 4 })).toEqual({ row: 2, col: 0 });
    host.remove();
  });
});

describe("gridCellControls / activation", () => {
  it("finds the enabled control of a cell and skips disabled ones", () => {
    const host = buildGrid(1, 1, { buttons: true });
    const cell = host.firstElementChild as HTMLElement;
    expect(gridCellControls(cell).map((el) => el.textContent)).toEqual(["action-0-0"]);
    (cell.querySelector("button") as HTMLButtonElement).disabled = true;
    expect(gridCellControls(cell)).toEqual([]);
    host.remove();
  });

  it("clicks the cell's control on activation, and the cell itself when it has none", () => {
    const host = buildGrid(1, 1, { buttons: true });
    const cell = host.firstElementChild as HTMLElement;
    const onClick = vi.fn();
    const cellClick = vi.fn();
    cell.addEventListener("click", cellClick);
    const btn = cell.querySelector("button")!;
    btn.addEventListener("click", onClick);

    expect(activateGridCell(cell)).toBe(true);
    expect(onClick).toHaveBeenCalledTimes(1);
    // bubbling means the cell handler still sees it, exactly like a real mouse click.
    expect(cellClick).toHaveBeenCalledTimes(1);
    host.remove();
  });

  it("runs the fallback only for a control-less cell, and nothing when activation is suppressed", () => {
    const host = buildGrid(1, 1);
    const cell = host.firstElementChild as HTMLElement;
    const fallback = vi.fn();
    expect(activateGridCell(cell, { fallback })).toBe(true);
    expect(fallback).toHaveBeenCalledWith(cell);
    expect(activateGridCell(cell, { allowControl: false, fallback })).toBe(false);
    expect(activateGridCell(cell)).toBe(false); // no controls, no fallback
    host.remove();
  });

  it("knows that only checkboxes and details need a hand-clicked Enter", () => {
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    const radio = document.createElement("input");
    radio.type = "radio";
    const text = document.createElement("input");
    const button = document.createElement("button");
    const details = document.createElement("details");
    expect(gridCellNeedsManualActivation(checkbox)).toBe(true);
    expect(gridCellNeedsManualActivation(radio)).toBe(true);
    expect(gridCellNeedsManualActivation(details)).toBe(true);
    expect(gridCellNeedsManualActivation(text)).toBe(false);
    expect(gridCellNeedsManualActivation(button)).toBe(false);
    expect(gridCellNeedsManualActivation(document.createElement("span"))).toBe(false);
  });
});

describe("focusGridCell", () => {
  it("moves DOM focus to the requested cell", () => {
    const host = buildGrid();
    const el = focusGridCell(host, 2, 3);
    expect(el).toBeTruthy();
    expect(el).toBe(host.querySelector(`[${GRID_ROW_ATTR}="2"][${GRID_COL_ATTR}="3"]`));
    expect(document.activeElement).toBe(el);
    expect(focusGridCell(host, 9, 9)).toBeNull();
    expect(focusGridCell(null, 0, 0)).toBeNull();
    host.remove();
  });
});

describe("isGridElementVisible", () => {
  it("follows display:none on the element itself (how a column is dropped below a breakpoint)", () => {
    const host = document.createElement("div");
    const shown = document.createElement("span");
    const hidden = document.createElement("span");
    hidden.style.display = "none";
    const collapsed = document.createElement("span");
    collapsed.style.visibility = "hidden";
    host.append(shown, hidden, collapsed);
    document.body.append(host);
    expect(isGridElementVisible(shown)).toBe(true);
    expect(isGridElementVisible(hidden)).toBe(false);
    expect(isGridElementVisible(collapsed)).toBe(false);
    expect(isGridElementVisible(null)).toBe(false);
    host.remove();
  });
});
