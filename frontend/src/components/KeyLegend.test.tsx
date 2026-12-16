import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { KeyLegend, KEY_LEGEND_ITEMS } from "./KeyLegend";

describe("KeyLegend", () => {
  it("renders every default item with its keys as kbd chips", () => {
    render(<KeyLegend />);
    expect(screen.getByRole("contentinfo", { name: "Keyboard shortcuts" })).toBeTruthy();
    for (const item of KEY_LEGEND_ITEMS) {
      expect(screen.getByText(item.action)).toBeTruthy();
    }
    expect(document.querySelectorAll("kbd.rh-keys-key").length).toBe(
      KEY_LEGEND_ITEMS.reduce((n, i) => n + i.keys.length, 0)
    );
  });

  it("renders the keys the spec promises", () => {
    render(<KeyLegend />);
    for (const key of ["?", "/", "b", "t", "g", "d", "Esc"]) {
      expect(screen.getAllByText(key).length).toBeGreaterThan(0);
    }
  });

  it("takes a host-supplied item list instead of its own", () => {
    render(<KeyLegend items={[{ keys: ["j"], action: "next row" }]} />);
    expect(screen.getByText("next row")).toBeTruthy();
    expect(screen.queryByText("shortcuts")).toBeNull();
  });

  it("renders nothing when there is nothing to list", () => {
    const { container } = render(<KeyLegend items={[]} />);
    expect(container.innerHTML).toBe("");
  });
});
