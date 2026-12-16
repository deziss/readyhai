import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CHUNK_AUTO_RELOAD_KEY,
  chunkAutoReloadUsed,
  chunkErrorDetail,
  isBrowserOnline,
  isChunkLoadError,
  reloadApp,
  takeChunkAutoReloadTicket,
} from "./chunk-error";

/** The exact shape webpack/Next 16 + Turbopack throw when a hashed bundle disappears mid-session. */
function chunkLoadError(message = "Loading chunk 4213 failed.\n(missing: /_next/static/chunks/4213-abc.js)") {
  const err = new Error(message);
  err.name = "ChunkLoadError";
  return err;
}

afterEach(() => {
  window.sessionStorage.clear();
});

describe("isChunkLoadError", () => {
  it("recognises a webpack-style ChunkLoadError", () => {
    expect(isChunkLoadError(chunkLoadError())).toBe(true);
  });

  it("recognises the Turbopack / Next 16 wording with no ChunkLoadError name", () => {
    expect(
      isChunkLoadError(new Error('Failed to load chunk /_next/static/chunks/7021-1a2b.js "404"')),
    ).toBe(true);
  });

  it("recognises a name-only ChunkLoadError with an empty message", () => {
    expect(isChunkLoadError(chunkLoadError(""))).toBe(true);
  });

  it("recognises a wrapped load failure via error.cause", () => {
    const wrapped = new Error("Failed to hydrate view");
    // `cause` is standard from ES2022; assignable in the DOM-lib types used here.
    (wrapped as Error & { cause?: unknown }).cause = chunkLoadError(
      'Failed to load chunk /_next/static/chunks/111-x.js "404"',
    );
    expect(isChunkLoadError(wrapped)).toBe(true);
  });

  it("recognises dynamic-import and CSS-chunk wording from the browsers themselves", () => {
    expect(
      isChunkLoadError(
        new Error(
          "error loading dynamically imported module: https://app.readyhai.dev/_next/static/chunks/views.js",
        ),
      ),
    ).toBe(true);
    expect(isChunkLoadError(new Error("Loading CSS chunk 7 failed"))).toBe(true);
    expect(isChunkLoadError(new Error("Unable to preload CSS for /_next/static/css/3c.css"))).toBe(true);
    expect(
      isChunkLoadError(
        new Error("A problem occurred while loading chunk /_next/static/chunks/pool-9.js"),
      ),
    ).toBe(true);
  });

  it("recognises a rejected string (some loaders reject with the message itself)", () => {
    expect(isChunkLoadError("Failed to load chunk /_next/static/chunks/9.js")).toBe(true);
  });

  it("does NOT mislabel real bugs as stale chunks", () => {
    const realBugs = [
      new TypeError("Cannot read properties of undefined (reading 'map')"),
      new Error("Failed to load /api/runs: 500 Internal Server Error"),
      new Error("Failed to load http://localhost:3000/api/fleet/targets 502 Bad Gateway"),
      new Error("ReferenceError: x is not defined"),
      new Error("Hydration failed because the initial UI does not match"),
      new Error(""),
      new Error("loading chunks of data took too long"),
      { name: "ApiError", message: "unauthorized" },
      null,
      undefined,
      0,
      false,
      Symbol("x"),
    ];
    for (const bug of realBugs) expect(isChunkLoadError(bug)).toBe(false);
  });

  it("only walks the cause chain so far, and cannot be looped by a cyclic cause", () => {
    const a: Error & { cause?: unknown } = new Error("a");
    const b: Error & { cause?: unknown } = new Error("b");
    a.cause = b;
    b.cause = a;
    expect(isChunkLoadError(a)).toBe(false);

    // A chunk error buried under more than MAX_CAUSE_DEPTH wrappers is not chased: bounded work,
    // never a long (or cyclic) walk on a hot error path. Matching stops; it does not throw.
    const outer: Error & { cause?: unknown } = new Error("outer");
    let head: Error & { cause?: unknown } = outer;
    for (let i = 0; i < 12; i += 1) {
      const next: Error & { cause?: unknown } = new Error(`level-${i}`);
      head.cause = next;
      head = next;
    }
    head.cause = chunkLoadError("Loading chunk 1 failed");
    expect(isChunkLoadError(outer)).toBe(false);
  });
});

describe("chunkErrorDetail", () => {
  it("prefers the missing asset path, which is what an operator reports", () => {
    const detail = chunkErrorDetail(
      chunkLoadError("Loading chunk 4213 failed.\n(missing: /_next/static/chunks/4213-abc.js)"),
    );
    expect(detail).toBe("/_next/static/chunks/4213-abc.js");
  });

  it("folds whitespace and clips long messages so a panel cannot widen", () => {
    const long = `Failed to load.\n   ${"x".repeat(400)}`;
    const detail = chunkErrorDetail(new Error(long));
    expect(detail.includes("\n")).toBe(false);
    expect(detail.length).toBeLessThanOrEqual(180);
    expect(detail.endsWith("…")).toBe(true);
  });

  it("falls back to the error name when there is no message, and to \"\" for junk", () => {
    expect(chunkErrorDetail(chunkLoadError(""))).toBe("ChunkLoadError");
    expect(chunkErrorDetail(null)).toBe("");
    expect(chunkErrorDetail(undefined)).toBe("");
  });
});

describe("automatic-reload loop guard", () => {
  it("grants the ticket exactly once per session", () => {
    expect(window.sessionStorage.getItem(CHUNK_AUTO_RELOAD_KEY)).toBeNull();
    expect(takeChunkAutoReloadTicket()).toBe(true);
    expect(chunkAutoReloadUsed()).toBe(true);
    expect(takeChunkAutoReloadTicket()).toBe(false);
    expect(takeChunkAutoReloadTicket()).toBe(false);
    // A fresh page in the same tab still refuses: the flag survives navigation, which is the point.
    expect(window.sessionStorage.getItem(CHUNK_AUTO_RELOAD_KEY)).toBeTruthy();
  });

  it("refuses the ticket when storage is blocked, so blocked storage cannot loop reloads", () => {
    const original = Object.getOwnPropertyDescriptor(window, "sessionStorage");
    Object.defineProperty(window, "sessionStorage", {
      configurable: true,
      get() {
        throw new Error("SecurityError: storage access denied");
      },
    });
    try {
      expect(takeChunkAutoReloadTicket()).toBe(false);
      // "Already used" is the safe reading: no automatic reload, manual button only.
      expect(chunkAutoReloadUsed()).toBe(true);
    } finally {
      if (original) Object.defineProperty(window, "sessionStorage", original);
    }
  });

  it("refuses the ticket when a write throws even though reads work (quota / private mode)", () => {
    const original = Object.getOwnPropertyDescriptor(window, "sessionStorage");
    const store = new Map<string, string>();
    Object.defineProperty(window, "sessionStorage", {
      configurable: true,
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: () => {
          throw new Error("QuotaExceededError");
        },
      },
    });
    try {
      expect(takeChunkAutoReloadTicket()).toBe(false);
    } finally {
      if (original) Object.defineProperty(window, "sessionStorage", original);
    }
  });
});

describe("isBrowserOnline", () => {
  function withOnLine(value: boolean | undefined, body: () => void) {
    const original = Object.getOwnPropertyDescriptor(window.navigator, "onLine");
    Object.defineProperty(window.navigator, "onLine", {
      configurable: true,
      get: () => value,
    });
    try {
      body();
    } finally {
      if (original) Object.defineProperty(window.navigator, "onLine", original);
      else delete (window.navigator as unknown as Record<string, unknown>).onLine;
    }
  }

  it("is false only when the browser explicitly says it is offline", () => {
    withOnLine(false, () => expect(isBrowserOnline()).toBe(false));
    withOnLine(true, () => expect(isBrowserOnline()).toBe(true));
    // An unknown answer counts as online so the automatic reload keeps its normal behaviour.
    withOnLine(undefined, () => expect(isBrowserOnline()).toBe(true));
  });

  it("an offline browser keeps its reload ticket unspent", () => {
    withOnLine(false, () => {
      expect(isBrowserOnline()).toBe(false);
      // The helper itself does not consume the ticket; the boundary checks online-ness first.
      expect(chunkAutoReloadUsed()).toBe(false);
    });
    expect(takeChunkAutoReloadTicket()).toBe(true);
  });
});

describe("reloadApp", () => {
  /*
   * jsdom's `Location.reload` is non-writable and non-configurable on the instance (and calling the
   * real one only logs "Not implemented: navigation"), so these tests swap `window.location` itself
   * for a plain object and put the original straight back. `window.location` is an own property of
   * the jsdom window, so `defineProperty` with a restore in `finally` is reliable.
   */
  function withStubbedLocation(stub: Partial<Location>, body: (stubbed: Partial<Location>) => void) {
    const original = window.location;
    const location = { href: "http://localhost:3000/studio", ...stub } as Location;
    Object.defineProperty(window, "location", { value: location, configurable: true, writable: true });
    try {
      body(location);
    } finally {
      Object.defineProperty(window, "location", {
        value: original,
        configurable: true,
        writable: true,
      });
    }
  }

  const thrower = () => {
    throw new Error("navigation blocked");
  };

  it("reloads through location.reload", () => {
    const reload = vi.fn();
    withStubbedLocation({ reload }, (stubbed) => {
      reloadApp();
      expect(reload).toHaveBeenCalledTimes(1);
      expect(stubbed.reload).toBe(reload);
    });
  });

  it("falls back to re-navigating the current href when reload throws", () => {
    const assign = vi.fn();
    withStubbedLocation({ reload: thrower, assign }, () => {
      reloadApp();
      expect(assign).toHaveBeenCalledTimes(1);
      expect(String(assign.mock.calls[0][0])).toBe("http://localhost:3000/studio");
    });
  });

  it("never throws when the whole location object is hostile", () => {
    withStubbedLocation({ reload: thrower, assign: thrower }, () => {
      expect(() => reloadApp()).not.toThrow();
    });
  });

  it("never throws when there is no location at all (SSR-safe import of the module)", () => {
    withStubbedLocation({}, () => {
      const original = window.location;
      Object.defineProperty(window, "location", {
        // `href` missing on purpose: the fallback must fail closed, not loudly.
        value: { reload: thrower } as unknown as Location,
        configurable: true,
        writable: true,
      });
      try {
        expect(() => reloadApp()).not.toThrow();
      } finally {
        Object.defineProperty(window, "location", {
          value: original,
          configurable: true,
          writable: true,
        });
      }
    });
  });

  it("is a no-op that never throws in a server render (no window)", () => {
    // The module must stay importable from a Server Component tree: reloadApp guards on window,
    // so calling it outside the browser must not crash a render.
    const originalWindow = globalThis.window;
    // @ts-expect-error deliberately removing window to emulate SSR
    delete globalThis.window;
    try {
      expect(() => reloadApp()).not.toThrow();
      expect(takeChunkAutoReloadTicket()).toBe(false);
      expect(chunkAutoReloadUsed()).toBe(false);
    } finally {
      Object.defineProperty(globalThis, "window", { value: originalWindow, configurable: true });
    }
  });
});
