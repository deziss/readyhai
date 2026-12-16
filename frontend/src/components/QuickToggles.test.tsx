import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { QuickToggles } from "./QuickToggles";

describe("QuickToggles (phase 1B: density only)", () => {
  it("renders the density button with square sizing; theme lives in the topbar", () => {
    const { container } = render(<QuickToggles />);
    const buttons = screen.getAllByRole("button");
    expect(buttons).toHaveLength(1);
    expect(buttons[0].getAttribute("aria-label")).toMatch(/density/i);
    for (const btn of buttons) {
      expect(btn.className).toContain("h-8");
      expect(btn.className).toContain("w-8");
    }
    const wrapper = container.firstElementChild as HTMLElement;
    expect(wrapper.className).toContain("gap-2");
  });
});
