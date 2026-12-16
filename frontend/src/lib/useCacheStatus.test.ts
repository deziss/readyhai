import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * useCacheStatus exists to stop React #418: the stored-cache facts must NOT be visible during the
 * first (hydration) render, because the server has no localStorage and paints the empty state.
 * The store lives at module scope, so every test re-imports a fresh copy of the module.
 */

async function freshCache() {
  vi.resetModules();
  window.localStorage.clear();
  const mod = await import("./cache");
  mod.clearCache();
  return mod;
}

beforeEach(() => {
  vi.useRealTimers();
});

describe("useCacheStatus", () => {
  it("reports not-ready with zero facts on the first render, even with data stored", async () => {
    const { useCacheStatus, writeCache } = await freshCache();
    writeCache("/api/scans", { a: 1 });
    const { result } = renderHook(() => useCacheStatus());
    // During hydration the snapshot must equal the server paint: nothing measured yet.
    expect(result.current).toEqual({ ready: false, keys: 0, bytes: 0, oldestTs: null });
  });

  it("becomes ready on the next tick and counts the stored keys", async () => {
    const { useCacheStatus, writeCache } = await freshCache();
    const now = Date.parse("2026-01-20T12:00:00Z");
    writeCache("/api/a", "x", now - 5_000);
    writeCache("/api/b", "yy", now);
    const { result } = renderHook(() => useCacheStatus());
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
    expect(result.current.ready).toBe(true);
    expect(result.current.keys).toBe(2);
    expect(result.current.bytes).toBeGreaterThan(0);
    expect(result.current.oldestTs).toBe(now - 5_000);
  });

  it("reports ready with no keys when storage is empty", async () => {
    const { useCacheStatus } = await freshCache();
    const { result } = renderHook(() => useCacheStatus());
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
    expect(result.current).toEqual({ ready: true, keys: 0, bytes: 0, oldestTs: null });
  });

  it("updates when the cache is written after mount", async () => {
    const { useCacheStatus, writeCache } = await freshCache();
    const { result } = renderHook(() => useCacheStatus());
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
    expect(result.current.keys).toBe(0);
    await act(async () => {
      writeCache("/api/new", { v: 1 });
    });
    expect(result.current.ready).toBe(true);
    expect(result.current.keys).toBe(1);
  });
});
