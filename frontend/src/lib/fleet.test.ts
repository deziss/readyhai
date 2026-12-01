import { describe, expect, it } from "vitest";
import {
  asTargetList,
  asTrends,
  regressionSentence,
  scoreText,
  seenText,
} from "./fleet";

describe("asTargetList", () => {
  it("tolerates garbage the same way VulnsView readers do", () => {
    expect(asTargetList(null)).toEqual([]);
    expect(asTargetList({ targets: "nope", targets_n: 0 })).toEqual([]);
    expect(asTargetList({ targets: [null, 3], targets_n: 2 })).toEqual([]);
  });

  it("keeps absent measurements absent — never guesses", () => {
    const rows = asTargetList({
      targets: [
        {
          key: "k",
          target: "http://t/",
          // verdict, score, defects, findings all absent
        },
      ],
      targets_n: 1,
    });
    expect(rows).toHaveLength(1);
    const r = rows[0];
    expect(r.label).toBe("http://t/");
    expect(r.verdict).toBeNull();
    expect(r.verdict_basis).toBe("none");
    expect(r.readiness_score).toBeNull();
    expect(r.defects).toBeNull();
    expect(r.engine_findings).toBeNull();
    expect(r.last_seen).toBeNull();
    expect(r.active).toBe(false);
  });

  it("passes a full row through", () => {
    const rows = asTargetList({
      targets: [
        {
          key: "k",
          label: "t",
          target: "http://t",
          last_seen: "2026-12-01T00:00:00Z",
          verdict: "NO_GO",
          verdict_basis: "agent",
          agent_verdict: "NO_GO",
          readiness_score: 42,
          defects: 3,
          approval: null,
          active: true,
          engine_verdict: "WARN",
          engine_findings: 7,
          last_scan_id: "s1",
          open_vulns: 2,
          verified_open: 1,
          unverified_open: 1,
        },
      ],
      targets_n: 1,
    });
    expect(rows[0].verdict).toBe("NO_GO");
    expect(rows[0].readiness_score).toBe(42);
    expect(rows[0].active).toBe(true);
  });
});

describe("asTrends", () => {
  it("a missing `regressed` stays null, never false", () => {
    const t = asTrends({ target_key: "k", points: [] });
    expect(t.regressed).toBeNull();
    expect(t.points).toEqual([]);
    expect(t.window_days).toBe(14);
  });

  it("reads the empty payload the backend returns for unknown targets", () => {
    const t = asTrends({
      target_key: "k",
      label: null,
      window_days: 30,
      points: [],
      points_n: 0,
      comparable_points_n: 0,
      regressed: null,
      regressed_reason: "no runs or scans found for this target",
    });
    expect(t.regressed).toBeNull();
    expect(t.regressed_reason).toBe("no runs or scans found for this target");
    expect(t.label).toBeNull();
  });

  it("keeps bool and null verdicts honest in points", () => {
    const t = asTrends({
      points: [
        { ts: "2026-12-01T00:00:00Z", source: "agent", verdict: "GO", score: 91 },
        { ts: "2026-12-02T00:00:00Z", source: "engine", verdict: null, score: null },
      ],
      regressed: false,
    });
    expect(t.regressed).toBe(false);
    expect(t.points[0].score).toBe(91);
    expect(t.points[1].verdict).toBeNull();
    expect(t.points[1].score).toBeNull();
  });
});

describe("regressionSentence", () => {
  const base = asTrends({ target_key: "k", points: [] });

  it("says regressed when the backend says true", () => {
    const s = regressionSentence({ ...base, regressed: true });
    expect(s.tone).toBe("bad");
    expect(s.text).toMatch(/Regressed/);
  });

  it("says holding when the backend says false", () => {
    const s = regressionSentence({ ...base, regressed: false });
    expect(s.tone).toBe("ok");
  });

  it("quotes the backend reason when it declined to answer", () => {
    const s = regressionSentence({
      ...base,
      regressed: null,
      regressed_reason: "only one comparable verdict in the window",
    });
    expect(s.tone).toBe("unknown");
    expect(s.text).toContain("only one comparable verdict in the window");
  });

  it("never renders a null answer as 'holding'", () => {
    const s = regressionSentence({ ...base, regressed: null, regressed_reason: null });
    expect(s.text).not.toMatch(/Holding/);
    expect(s.tone).toBe("unknown");
  });
});

describe("scoreText / seenText", () => {
  it("renders null score as an em dash, never 0", () => {
    expect(scoreText(null)).toBe("—");
    expect(scoreText(42.6)).toBe("43");
    expect(scoreText(0)).toBe("0"); // a real zero stays a zero
  });

  it("renders null time as an em dash", () => {
    expect(seenText(null)).toBe("—");
    expect(seenText("garbage")).toBe("—");
  });

  it("formats recent times", () => {
    const now = Date.parse("2026-12-03T12:00:00Z");
    expect(seenText("2026-12-03T11:45:00Z", now)).toBe("15m ago");
    expect(seenText("2026-12-03T06:00:00Z", now)).toBe("6h ago");
    expect(seenText("2026-11-29T12:00:00Z", now)).toBe("4d ago");
    expect(seenText("2026-12-03T12:10:00Z", now)).toBe("just now"); // future clock skew
  });
});
