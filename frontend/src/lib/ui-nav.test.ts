import { renderHook, act, cleanup } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NAV_GROUPS, NAV_ITEMS, useRailCollapsed } from "./ui-nav";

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

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe("nav model", () => {
  it("covers all ten views exactly once with unique g-chords", () => {
    const views = NAV_GROUPS.flatMap((g) => g.items.map((i) => i.view));
    expect(new Set(views).size).toBe(10);
    const gos = NAV_ITEMS.map((i) => i.go);
    expect(new Set(gos).size).toBe(gos.length);
  });
});

describe("useRailCollapsed", () => {
  it("starts expanded on a wide viewport and persists the toggle", () => {
    mockMatchMedia(false);
    const { result } = renderHook(() => useRailCollapsed());
    expect(result.current.collapsed).toBe(false);
    act(() => result.current.toggle());
    expect(result.current.collapsed).toBe(true);
    expect(window.localStorage.getItem("readyhai_nav_v1")).toBe("collapsed");
  });

  it("auto-collapses on a narrow viewport even when the stored choice is expanded", () => {
    mockMatchMedia(false);
    const first = renderHook(() => useRailCollapsed());
    act(() => first.result.current.toggle());
    act(() => first.result.current.toggle()); // stored: expanded
    first.unmount();
    mockMatchMedia(true);
    const { result } = renderHook(() => useRailCollapsed());
    expect(result.current.collapsed).toBe(true);
    expect(window.localStorage.getItem("readyhai_nav_v1")).not.toBe("collapsed");
  });
});
