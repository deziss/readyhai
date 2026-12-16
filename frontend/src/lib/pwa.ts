"use client";

/*
 * PWA plumbing, kept in one file so the policy is readable in one place:
 *
 * - The service worker registers only in production builds. In `next dev` a worker would fight
 *   hot reload and serve yesterday's bundle, which is the worst possible failure mode for a tool
 *   whose whole job is "what is true right now".
 * - Registration is best-effort: a failed register (insecure origin, blocked storage) leaves the
 *   app fully working online. Nothing else in the app waits on it.
 * - `useOnline` never claims "offline" during SSR: the server has no idea, and guessing wrong
 *   would flash a warning at every online user on the first paint.
 */

import { useEffect, useState } from "react";

export const SERVICE_WORKER_URL = "/sw.js";

/** Registers /sw.js once per document. Safe to call repeatedly. Resolves false when unsupported. */
export async function registerServiceWorker(): Promise<boolean> {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return false;
  if (process.env.NODE_ENV !== "production") return false;
  // Service workers need a secure context; a self-hosted http:// LAN deploy is legitimately common.
  if (typeof window !== "undefined" && !window.isSecureContext) return false;
  try {
    await navigator.serviceWorker.register(SERVICE_WORKER_URL, { scope: "/" });
    return true;
  } catch {
    return false; // offline support is an enhancement, never a dependency
  }
}

/* ------------------------------------------------------------------------ *
 * Connectivity
 * ------------------------------------------------------------------------ */

type OnlineListener = () => void;
const onlineListeners = new Set<OnlineListener>();
let onlineBound = false;

function bindOnlineEvents() {
  if (onlineBound || typeof window === "undefined") return;
  onlineBound = true;
  const ping = () => onlineListeners.forEach((l) => l());
  window.addEventListener("online", ping);
  window.addEventListener("offline", ping);
}

/**
 * Live connectivity for the current browser tab. Browsers do not all agree on what `navigator
 * .onLine` means for a captive portal, so this is deliberately reported as an observed fact ("last
 * read failed", "you are offline") rather than a promise about the server.
 */
export function useOnline(): boolean {
  const [online, setOnline] = useState(true); // server + first paint: assume online, never falsely warn
  useEffect(() => {
    bindOnlineEvents();
    const sync = () => setOnline(navigator.onLine);
    // One deferred tick rather than a direct call: setState in an effect body cascades a render.
    const t0 = window.setTimeout(sync, 0);
    const listener = () => setOnline(navigator.onLine);
    onlineListeners.add(listener);
    return () => {
      window.clearTimeout(t0);
      onlineListeners.delete(listener);
    };
  }, []);
  return online;
}
