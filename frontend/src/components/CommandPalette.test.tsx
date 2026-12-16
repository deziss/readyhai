import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, cleanup, waitFor } from "@testing-library/react";
import { CommandPalette, fuzzyScore, PALETTE_ITEMS, type PaletteContext } from "./CommandPalette";
import { platformModifier } from "@/lib/platform";
import { PREF_CHOICES, setPref, DEFAULT_PREFS } from "@/lib/prefs";
import { NAV_ITEMS } from "@/lib/ui-nav";

function makeCtx() {
  return {
    goTo: vi.fn(),
    focusTarget: vi.fn(),
    toggleRail: vi.fn(),
    showShortcuts: vi.fn(),
    printReport: vi.fn(),
  } as unknown as PaletteContext & Record<string, ReturnType<typeof vi.fn>>;
}

const search = () => screen.getByLabelText("Command palette search");
const type = (q: string) => fireEvent.change(search(), { target: { value: q } });

describe("platformModifier", () => {
  it("shows the command glyph on Apple platforms and Ctrl elsewhere", () => {
    expect(platformModifier("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")).toBe("\u2318");
    expect(platformModifier("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)")).toBe("\u2318");
    expect(platformModifier("Mozilla/5.0 (X11; Linux x86_64)")).toBe("Ctrl");
    expect(platformModifier("Mozilla/5.0 (Windows NT 10.0)")).toBe("Ctrl");
  });
});

describe("fuzzyScore", () => {
  it("ranks a prefix above a word-start hit, and a word start above a mid-word hit", () => {
    const prefix = fuzzyScore("vu", "Vulns")!;
    const wordStart = fuzzyScore("o", "Open Vulns")!;
    const midWord = fuzzyScore("ln", "Vulns")!;
    expect(prefix).toBeGreaterThan(wordStart);
    expect(wordStart).toBeGreaterThan(midWord);
  });

  it("returns null when a query character is absent", () => {
    expect(fuzzyScore("zzz", "Vulns")).toBeNull();
  });

  it("is case-insensitive and ignores surrounding space", () => {
    expect(fuzzyScore("  DASH ", "Dashboard")).not.toBeNull();
  });

  it("matches on keywords that are not in the label", () => {
    // "sast" appears only in the Scans nav item's keyword list.
    const items = PALETTE_ITEMS.filter((i) => fuzzyScore("sast", `${i.label} ${i.keywords ?? ""}`) !== null);
    expect(items.map((i) => i.id)).toContain("go:scans_history");
  });
});

describe("PALETTE_ITEMS", () => {
  it("offers every rail destination as a Go item, carrying its g-chord as the hint", () => {
    for (const item of NAV_ITEMS) {
      const paletteItem = PALETTE_ITEMS.find((p) => p.id === `go:${item.view}`);
      expect(paletteItem).toBeTruthy();
      expect(paletteItem!.hint).toBe(item.go ? `g ${item.go}` : undefined);
    }
  });

  it("offers every theme and density choice as an appearance item", () => {
    for (const t of PREF_CHOICES.theme) expect(PALETTE_ITEMS.some((p) => p.id === `theme:${t}`)).toBe(true);
    for (const d of PREF_CHOICES.density) expect(PALETTE_ITEMS.some((p) => p.id === `density:${d}`)).toBe(true);
  });
});

describe("<CommandPalette>", () => {
  beforeEach(() => {
    cleanup();
    localStorage.clear();
    setPref("theme", DEFAULT_PREFS.theme);
  });

  it("filters the list as you type", () => {
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    type("vulns");
    expect(screen.getByTestId("palette-item-go:vulns")).toBeTruthy();
    expect(screen.queryByTestId("palette-item-go:settings")).toBeNull();
  });

  it("runs the highlighted item on Enter and asks to close", () => {
    const onClose = vi.fn();
    const ctx = makeCtx();
    render(<CommandPalette onClose={onClose} ctx={ctx} />);
    type("toolbox");
    fireEvent.keyDown(search(), { key: "Enter" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("clicking an item runs it and stores it as a recent", async () => {
    const ctx = makeCtx();
    render(<CommandPalette onClose={vi.fn()} ctx={ctx} />);
    type("settings");
    fireEvent.click(screen.getByTestId("palette-item-go:settings"));
    await waitFor(() => expect(ctx.goTo).toHaveBeenCalledWith("settings"));
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem("readyhai_palette_recent_v1") || "[]")).toContain("go:settings"),
    );
  });

  it("shows a Recent section first when reopened with an empty query", async () => {
    localStorage.setItem("readyhai_palette_recent_v1", JSON.stringify(["go:vulns"]));
    render(<CommandPalette onClose={vi.fn()} ctx={makeCtx()} />);
    await waitFor(() => expect(screen.getByText("Recent")).toBeTruthy());
    // The recent row is also the first option in the list.
    expect(screen.getAllByRole("option")[0].getAttribute("id")).toContain("go:vulns");
  });

  it("moves the active option with arrow keys", () => {
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    type("settings"); // narrows to a stable small subset
    const options = screen.getAllByRole("option");
    expect(options[0].getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(search(), { key: "ArrowDown" });
    const after = screen.getAllByRole("option");
    expect(after[0].getAttribute("aria-selected")).toBe("false");
    expect(after[1].getAttribute("aria-selected")).toBe("true");
  });

  it("wraps from the last option to the first", () => {
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    type("animations"); // exactly two items: on / off
    expect(screen.getAllByRole("option").length).toBe(2);
    fireEvent.keyDown(search(), { key: "ArrowDown" }); // -> index 1
    fireEvent.keyDown(search(), { key: "ArrowDown" }); // -> wraps to 0
    expect(screen.getAllByRole("option")[0].getAttribute("aria-selected")).toBe("true");
  });

  it("closes when the dialog is cancelled (Esc) rather than handling Esc twice", () => {
    const onClose = vi.fn();
    render(<CommandPalette onClose={onClose} ctx={makeCtx()} />);
    fireEvent(screen.getByTestId("command-palette"), new Event("cancel", { bubbles: false, cancelable: true }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("dismisses when the scrim is pressed, not when the panel is", () => {
    const onClose = vi.fn();
    render(<CommandPalette onClose={onClose} ctx={makeCtx()} />);
    fireEvent.mouseDown(screen.getByTestId("command-palette"));
    expect(onClose).toHaveBeenCalledTimes(1);
    onClose.mockClear();
    fireEvent.mouseDown(screen.getByRole("listbox"));
    expect(onClose).not.toHaveBeenCalled();
  });

  it("applies an appearance preference from the palette", async () => {
    render(<CommandPalette onClose={vi.fn()} ctx={makeCtx()} />);
    type("light theme");
    fireEvent.click(screen.getByTestId("palette-item-theme:light"));
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe("light"));
  });

  it("marks the stored choice as current, and tells a screen reader the others are not", async () => {
    setPref("theme", "light");
    render(<CommandPalette onClose={vi.fn()} ctx={makeCtx()} />);
    type("theme");
    await waitFor(() =>
      expect(screen.getByTestId("palette-item-theme:light").querySelector(".rh-dot--go")).toBeTruthy(),
    );
    const dark = screen.getByTestId("palette-item-theme:dark");
    expect(dark.querySelector(".rh-dot--go")).toBeNull();
    expect(dark.textContent).toContain("not current");
  });

  it("groups the unfiltered list into intent sections", () => {
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    expect(screen.getByText("Go to")).toBeTruthy();
    expect(screen.getByText("Appearance")).toBeTruthy();
    expect(screen.getByText("Actions")).toBeTruthy();
  });

  it("explains an empty result set instead of showing a blank box", () => {
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    type("qqqqzzz");
    expect(screen.getByText(/No view, run or setting matches/)).toBeTruthy();
    expect(screen.queryByRole("option")).toBeNull();
  });

  it("prints a real shortcut on rows that have one", () => {
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    type("keyboard shortcuts");
    expect(screen.getByTestId("palette-item-action:shortcuts").textContent).toContain("?");
  });

  it("keeps a corrupt recents store from breaking the palette", () => {
    localStorage.setItem("readyhai_palette_recent_v1", "{not json");
    render(<CommandPalette onClose={() => {}} ctx={makeCtx()} />);
    expect(screen.getAllByRole("option").length).toBeGreaterThan(0);
    expect(screen.queryByText("Recent")).toBeNull();
  });
});
