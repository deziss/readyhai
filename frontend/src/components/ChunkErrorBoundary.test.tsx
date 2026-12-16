import type { ReactNode } from "react";
import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ChunkErrorBoundary } from "./ChunkErrorBoundary";
import { CHUNK_AUTO_RELOAD_KEY } from "@/lib/chunk-error";

/**
 * jsdom cannot fail a real dynamic import, so the stale-chunk path is simulated the way React sees
 * it: a child that throws during render, with the shape Next/webpack gives the throwable. React logs
 * every boundary catch loudly, so console.error is captured rather than printed.
 */
function fakeChunkLoadError(): Error {
  const err = new Error(
    'Failed to load chunk /_next/static/chunks/7021-1a2b3c.js "404"\n    at script onerror',
  );
  err.name = "ChunkLoadError";
  return err;
}

type Mode = { kind: "ok" } | { kind: "chunk" } | { kind: "bug" } | { kind: "throw-string" };

function Probe({ mode }: { mode: Mode }) {
  if (mode.kind === "chunk") throw fakeChunkLoadError();
  if (mode.kind === "bug") throw new TypeError("Cannot read properties of undefined (reading 'map')");
  if (mode.kind === "throw-string") throw "Something went odd";
  return <p>dashboard content</p>;
}

let errSpy: ReturnType<typeof vi.spyOn>;
let logged: unknown[][];

beforeEach(() => {
  window.sessionStorage.clear();
  logged = [];
  errSpy = vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
    logged.push(args);
  });
});

afterEach(() => {
  errSpy.mockRestore();
  window.sessionStorage.clear();
});

function boundaryLog(prefix: string): boolean {
  return logged.some(
    (args) => typeof args[0] === "string" && (args[0] as string).startsWith(prefix),
  );
}

describe("ChunkErrorBoundary", () => {
  it("renders its children untouched while nothing throws", () => {
    render(
      <ChunkErrorBoundary region="the dashboard" autoReloadOnce={false}>
        <Probe mode={{ kind: "ok" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.getByText("dashboard content")).toBeTruthy();
    expect(screen.queryByTestId("chunk-error-boundary")).toBeNull();
    expect(boundaryLog("[readyhai]")).toBe(false);
  });

  it("shows the honest 'app was updated' fallback for a stale chunk, with a real Reload button", () => {
    const reload = vi.fn();
    render(
      <ChunkErrorBoundary region="the dashboard" autoReloadOnce={false} reload={reload}>
        <Probe mode={{ kind: "chunk" }} />
      </ChunkErrorBoundary>,
    );
    const panel = screen.getByTestId("chunk-error-boundary");
    expect(panel.getAttribute("data-chunk-error")).toBe("true");
    expect(panel.getAttribute("role")).toBe("alert");
    // Names the cause and the area, never a bare "something went wrong".
    expect(panel.textContent).toContain("ReadyHai was updated while this page was open");
    expect(panel.textContent).toContain("the dashboard");
    // The missing asset is quoted so the operator can act on it.
    const code = panel.querySelector("code");
    expect(code).toBeTruthy();
    expect(code?.textContent).toBe("/_next/static/chunks/7021-1a2b3c.js");

    const button = screen.getByTestId("chunk-error-reload");
    expect(button.tagName).toBe("BUTTON");
    expect(button.textContent).toBe("Reload");
    expect(reload).not.toHaveBeenCalled();
    act(() => button.click());
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("logs every chunk failure instead of swallowing it quietly", () => {
    render(
      <ChunkErrorBoundary region="the dashboard" autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "chunk" }} />
      </ChunkErrorBoundary>,
    );
    expect(boundaryLog("[readyhai] stale bundle")).toBe(true);
  });

  it("does NOT relabel a real render bug as an update", () => {
    const reload = vi.fn();
    render(
      <ChunkErrorBoundary region="the Network lab" autoReloadOnce={false} reload={reload}>
        <Probe mode={{ kind: "bug" }} />
      </ChunkErrorBoundary>,
    );
    const panel = screen.getByTestId("chunk-error-boundary");
    expect(panel.getAttribute("data-chunk-error")).toBe("false");
    expect(panel.textContent).toContain("Something broke");
    expect(panel.textContent).toContain("the Network lab");
    // The proof that matters: no update wording, and it is called a bug.
    expect(panel.textContent.toLowerCase()).not.toContain("updated");
    expect(panel.textContent).toContain("This is a bug, not an update");
    // Distinct recovery affordance: retry the view, since reloading fixes nothing.
    expect(screen.getByTestId("chunk-error-retry").tagName).toBe("BUTTON");
    expect(boundaryLog("[readyhai] unhandled error")).toBe(true);
    // And the original defect survives into the log, not replaced by our prose.
    const loggedError = logged.find((a) => a[1] instanceof Error)?.[1] as Error;
    expect(loggedError.name).toBe("TypeError");
    expect(loggedError.message).toContain("reading 'map'");
    expect(reload).not.toHaveBeenCalled();
  });

  it("treats a non-Error throwable as a bug, not a chunk failure", () => {
    render(
      <ChunkErrorBoundary autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "throw-string" }} />
      </ChunkErrorBoundary>,
    );
    const panel = screen.getByTestId("chunk-error-boundary");
    expect(panel.getAttribute("data-chunk-error")).toBe("false");
    expect(panel.textContent?.toLowerCase()).not.toContain("updated");
  });

  it("counts an API failure that says 'failed to load' as a bug, never as an update", () => {
    function ApiFails(): ReactNode {
      throw new Error("Failed to load /api/runs: 502 Bad Gateway");
    }
    render(
      <ChunkErrorBoundary autoReloadOnce={false} reload={vi.fn()}>
        <ApiFails />
      </ChunkErrorBoundary>,
    );
    const panel = screen.getByTestId("chunk-error-boundary");
    expect(panel.getAttribute("data-chunk-error")).toBe("false");
    // The API's own words stay visible and untouched.
    expect(panel.textContent).toContain("Failed to load /api/runs: 502 Bad Gateway");
  });

  it("clears itself when resetKey changes, so switching views escapes the fallback", () => {
    const reload = vi.fn();
    const { rerender } = render(
      <ChunkErrorBoundary
        region="the dashboard"
        resetKey="dashboard"
        autoReloadOnce={false}
        reload={reload}
      >
        <Probe mode={{ kind: "chunk" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.getByTestId("chunk-error-boundary")).toBeTruthy();

    // Switching views both resets the boundary and mounts different children: healthy again.
    rerender(
      <ChunkErrorBoundary
        region="the toolbox"
        resetKey="toolbox"
        autoReloadOnce={false}
        reload={reload}
      >
        <Probe mode={{ kind: "ok" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.queryByTestId("chunk-error-boundary")).toBeNull();
    expect(screen.getByText("dashboard content")).toBeTruthy();
  });

  it("keeps children mounted while resetKey is unchanged (no reset loop)", () => {
    const { rerender } = render(
      <ChunkErrorBoundary resetKey="studio" autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "ok" }} />
      </ChunkErrorBoundary>,
    );
    rerender(
      <ChunkErrorBoundary resetKey="studio" autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "ok" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.getByText("dashboard content")).toBeTruthy();
  });

  it("auto-reloads exactly once per session, then only offers the button", async () => {
    const reload = vi.fn();
    const { rerender } = render(
      // Auto-reload on: a view with a missing bundle is dead anyway.
      <ChunkErrorBoundary region="the dashboard" reload={reload}>
        <Probe mode={{ kind: "chunk" }} />
      </ChunkErrorBoundary>,
    );
    // The reload is scheduled off the commit so React can finish unmounting the broken subtree.
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5));
    });
    expect(reload).toHaveBeenCalledTimes(1);
    // The copy promises the reload instead of demanding a click, and the button is still there.
    const panel = screen.getByTestId("chunk-error-boundary");
    expect(panel.textContent).toContain("Reloading now");
    expect(screen.getByTestId("chunk-error-reload")).toBeTruthy();
    // The single-shot ticket is spent, and survives navigation within the tab.
    expect(window.sessionStorage.getItem(CHUNK_AUTO_RELOAD_KEY)).toBeTruthy();

    // A second chunk failure later in the same session must NOT reload again: that is the loop.
    rerender(
      <ChunkErrorBoundary region="the toolbox" resetKey="toolbox" reload={reload}>
        <Probe mode={{ kind: "chunk" }} />
      </ChunkErrorBoundary>,
    );
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5));
    });
    expect(reload).toHaveBeenCalledTimes(1);
    const second = screen.getByTestId("chunk-error-boundary");
    expect(second.textContent?.toLowerCase()).not.toContain("reloading now");
    expect(second.textContent).toContain("Reload to pick up the new version");
    act(() => screen.getByTestId("chunk-error-reload").click());
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it("never auto-reloads when storage throws, and never reads storage while rendering", () => {
    const original = Object.getOwnPropertyDescriptor(window, "sessionStorage");
    Object.defineProperty(window, "sessionStorage", {
      configurable: true,
      get() {
        throw new Error("SecurityError: storage blocked");
      },
    });
    const reload = vi.fn();
    try {
      render(
        <ChunkErrorBoundary region="the dashboard" reload={reload}>
          <Probe mode={{ kind: "chunk" }} />
        </ChunkErrorBoundary>,
      );
      // No ticket means no automatic reload: blocked storage cannot produce a reload loop.
      expect(reload).not.toHaveBeenCalled();
      // …but the fallback still renders and the manual button still works.
      expect(screen.getByTestId("chunk-error-boundary")).toBeTruthy();
      act(() => screen.getByTestId("chunk-error-reload").click());
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      if (original) Object.defineProperty(window, "sessionStorage", original);
    }
  });

  it("does not auto-reload while the browser is offline (a doomed reload would lose the page)", () => {
    const reload = vi.fn();
    const original = Object.getOwnPropertyDescriptor(window.navigator, "onLine");
    Object.defineProperty(window.navigator, "onLine", { configurable: true, get: () => false });
    try {
      render(
        <ChunkErrorBoundary region="the dashboard" reload={reload}>
          <Probe mode={{ kind: "chunk" }} />
        </ChunkErrorBoundary>,
      );
    } finally {
      if (original) Object.defineProperty(window.navigator, "onLine", original);
    }
    expect(reload).not.toHaveBeenCalled();
    // The ticket stays unspent, so the session's one reload is still available once back online.
    expect(window.sessionStorage.getItem(CHUNK_AUTO_RELOAD_KEY)).toBeNull();
    // The button works regardless of connectivity, and its copy asks rather than promises.
    const panel = screen.getByTestId("chunk-error-boundary");
    expect(panel.textContent?.toLowerCase()).not.toContain("reloading now");
    act(() => screen.getByTestId("chunk-error-reload").click());
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("cancels a scheduled auto-reload when the boundary unmounts first", () => {
    vi.useFakeTimers();
    try {
      const reload = vi.fn();
      const { unmount } = render(
        <ChunkErrorBoundary region="the dashboard" reload={reload}>
          <Probe mode={{ kind: "chunk" }} />
        </ChunkErrorBoundary>,
      );
      unmount();
      vi.advanceTimersByTime(50);
      expect(reload).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("never swallows a healthy tree: children can render before and after a failure clears", () => {
    const { rerender } = render(
      <ChunkErrorBoundary resetKey={1} autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "chunk" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.getByTestId("chunk-error-boundary")).toBeTruthy();
    rerender(
      <ChunkErrorBoundary resetKey={2} autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "ok" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.getByText("dashboard content")).toBeTruthy();
    // A genuine bug that arrives afterwards is still reported as a bug.
    rerender(
      <ChunkErrorBoundary resetKey={3} autoReloadOnce={false} reload={vi.fn()}>
        <Probe mode={{ kind: "bug" }} />
      </ChunkErrorBoundary>,
    );
    expect(screen.getByTestId("chunk-error-boundary").getAttribute("data-chunk-error")).toBe("false");
  });
});
