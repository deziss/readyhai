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

describe("NavRail as a phone drawer (phase 5)", () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockMatchMedia(true);
  });

  const drawer = (over: Record<string, unknown> = {}) =>
    render(
      <NavRail
        activeView="vulns"
        onViewChange={() => {}}
        collapsed
        onToggleCollapsed={() => {}}
        asDrawer
        drawerOpen
        onCloseDrawer={() => {}}
        {...over}
      />
    );

  it("labels every row even though the icon-rail preference is on", () => {
    drawer();
    // A drawer steals no layout width, so the collapse-to-icons preference must not hide words.
    const studio = screen.getByText("Agent Studio");
    expect(studio.className).not.toContain("sr-only");
  });

  it("takes the drawer classes and its own close control", () => {
    drawer();
    const aside = document.querySelector("aside")!;
    expect(aside.className).toContain("rh-drawer");
    expect(aside.className).toContain("rh-drawer--open");
    expect(screen.getByLabelText("Close menu")).toBeTruthy();
  });

  it("is inert and hidden from the accessibility tree while closed", () => {
    render(
      <NavRail
        activeView="vulns"
        onViewChange={() => {}}
        collapsed
        onToggleCollapsed={() => {}}
        asDrawer
        drawerOpen={false}
        onCloseDrawer={() => {}}
      />
    );
    const aside = document.querySelector("aside")!;
    expect(aside.getAttribute("aria-hidden")).toBe("true");
    expect(aside.hasAttribute("inert") || (aside as HTMLElement).inert === true).toBe(true);
    expect(aside.className).not.toContain("rh-drawer--open");
  });

  it("closes on Escape", () => {
    const close = vi.fn();
    drawer({ onCloseDrawer: close });
    fireEvent.keyDown(document, { key: "Escape" });
    expect(close).toHaveBeenCalled();
  });

  it("does not react to Escape in rail mode", () => {
    const close = vi.fn();
    mockMatchMedia(false);
    render(
      <NavRail
        activeView="vulns"
        onViewChange={() => {}}
        collapsed={false}
        onToggleCollapsed={() => {}}
        asDrawer={false}
        drawerOpen
        onCloseDrawer={close}
      />
    );
    fireEvent.keyDown(document, { key: "Escape" });
    expect(close).not.toHaveBeenCalled();
  });
});
