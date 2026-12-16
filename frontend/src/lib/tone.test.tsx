import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { TONE_SHAPE, ToneChip, severityTone, toneChipClasses } from "./tone";

describe("severityTone", () => {
  it("maps severities, verdicts and statuses onto the five tones", () => {
    expect(severityTone("critical")).toBe("nogo");
    expect(severityTone("HIGH")).toBe("nogo");
    expect(severityTone("medium")).toBe("cond");
    expect(severityTone("conditional_go")).toBe("cond");
    expect(severityTone("LOW")).toBe("info");
    expect(severityTone("pass")).toBe("go");
    expect(severityTone("verified")).toBe("go");
    expect(severityTone("whatever")).toBe("neutral");
    expect(severityTone(undefined)).toBe("neutral");
  });
});

describe("ToneChip", () => {
  it("carries colour, letter and shape — never colour alone", () => {
    render(<ToneChip tone="cond">Warn</ToneChip>);
    const chip = screen.getByText("Warn").closest("span")!;
    expect(chip.className).toContain("bg-rh-cond/15");
    expect(chip.className).toContain(TONE_SHAPE.cond);
    expect(chip.querySelector('[aria-hidden="true"]')?.textContent).toBe("~");
  });

  it("hides the letter on request but keeps the shape", () => {
    render(<ToneChip tone="nogo" noLetter>Fail</ToneChip>);
    const chip = screen.getByText("Fail").closest("span")!;
    expect(chip.className).toContain(TONE_SHAPE.nogo);
    expect(chip.querySelector('[aria-hidden="true"]')?.textContent).toBe("");
  });

  it("distinct tones get distinct shapes (greyscale-legible)", () => {
    const shapes = Object.values(TONE_SHAPE);
    expect(new Set(shapes).size).toBe(shapes.length);
  });
});

describe("toneChipClasses", () => {
  it("composes colour and shape classes", () => {
    expect(toneChipClasses("go")).toBe("bg-rh-go/15 text-rh-go rh-chip-shape--go");
  });
});
