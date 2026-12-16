import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ProvenanceLine, verificationLine } from "./ProvenanceLine";

describe("verificationLine", () => {
  it("states the k-replay counts for confirmed findings", () => {
    expect(verificationLine({ verdict: "confirmed", k: 3, reproduced: 3 })).toBe(
      "Replay 3/3: reproduced, kept as a defect."
    );
  });

  it("labels flaky and not-reproduced outcomes", () => {
    expect(verificationLine({ verdict: "flaky", k: 3, reproduced: 1 })).toContain("1/3");
    expect(verificationLine({ verdict: "not_reproduced", k: 3, reproduced: 0 })).toContain("never reproduced");
  });
});

describe("ProvenanceLine", () => {
  it("cites the probe id and the replay", () => {
    render(<ProvenanceLine caseId="TC-012" verification={{ verdict: "confirmed", k: 3, reproduced: 3 }} />);
    expect(screen.getByText(/#TC-012/)).toBeTruthy();
    expect(screen.getByText(/Replay 3\/3/)).toBeTruthy();
  });

  it("says 'inconclusive' rather than going blank when nothing replayed", () => {
    render(<ProvenanceLine caseId="TC-9" verification={null} />);
    expect(screen.getByText(/inconclusive until replayed/)).toBeTruthy();
  });

  it("admits when no probe id was recorded", () => {
    render(<ProvenanceLine caseId={null} verification={null} />);
    expect(screen.getByText(/No probe id recorded/)).toBeTruthy();
  });
});
