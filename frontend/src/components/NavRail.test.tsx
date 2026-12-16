import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import { afterEach, describe, expect, it, vi, beforeEach } from "vitest";
import { NavRail } from "./NavRail";

vi.mock("@/lib/cache", () => ({
  useCachedApi: () => ({ data: { count: 3, vulns: [{ status: "open" }, { status: "open" }, { status: "open" }] } }),
}));

vi.mock("@/lib/prefs", () => ({
  pollIntervalMs: () => null,
  usePrefs: () => ({ motion: true }),
}));

// jsdom lacks matchMedia; the rail treats the viewport as wide unless a test says otherwise.
function mockMatchMedia(narrow: boolean) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: narrow,
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })),
  });
}

afterEach(cleanup);

describe("NavRail (phase 1B)", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockMatchMedia(false);
  });

  it("renders every view grouped, marking the active one", () => {
    render(<NavRail activeView="vulns" onViewChange={() => {}} collapsed={false} onToggleCollapsed={() => {}} />);
    for (const label of ["Dashboard", "Agent Studio", "UI & UX", "Agent History", "Scans", "Vulns", "Network Lab", "Toolbox", "Fleet", "Settings", "Docs"]) {
      expect(screen.getByText(label)).toBeTruthy();
    }
    expect(document.getElementById("nav-rail-vulns")?.getAttribute("aria-current")).toBe("page");
    expect(document.getElementById("nav-rail-dashboard")?.getAttribute("aria-current")).toBeNull();
  });

  it("calls onViewChange with the view id", () => {
    const fn = vi.fn();
    render(<NavRail activeView="dashboard" onViewChange={fn} collapsed={false} onToggleCollapsed={() => {}} />);
    fireEvent.click(screen.getByText("Toolbox"));
    expect(fn).toHaveBeenCalledWith("toolbox");
  });

  it("collapses to an icon rail: labels survive for a11y, toggle still works", () => {
    const toggle = vi.fn();
    render(<NavRail activeView="dashboard" onViewChange={() => {}} collapsed onToggleCollapsed={toggle} />);
    // Labels remain in the accessible tree (sr-only), not deleted.
    expect(screen.getByText("Agent Studio")).toBeTruthy();
    fireEvent.click(document.getElementById("nav-rail-toggle")!);
    expect(toggle).toHaveBeenCalled();
  });

  it("shows the open-findings badge from the same cached /api/vulns read", () => {
    render(<NavRail activeView="dashboard" onViewChange={() => {}} collapsed={false} onToggleCollapsed={() => {}} />);
    expect(document.querySelector('[aria-label="3 open findings"]')).toBeTruthy();
  });

  it("shows a running dot on Agent Studio when tasks are executing", () => {
    render(<NavRail activeView="dashboard" onViewChange={() => {}} collapsed={false} onToggleCollapsed={() => {}} runningAgentTasks={2} />);
    expect(screen.getByLabelText("Agent is running")).toBeTruthy();
  });
});
