import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { QuickToggles } from "./QuickToggles";

describe("QuickToggles", () => {
  it("renders theme and density buttons with square sizing and comfortable spacing", () => {
    const { container } = render(<QuickToggles />);
    const buttons = screen.getAllByRole("button");
    expect(buttons).toHaveLength(2);
    for (const btn of buttons) {
      expect(btn.className).toContain("h-8");
      expect(btn.className).toContain("w-8");
    }
    const wrapper = container.firstElementChild as HTMLElement;
    expect(wrapper.className).toContain("gap-2");
  });
});
