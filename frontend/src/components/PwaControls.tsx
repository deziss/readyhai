"use client";

import { useEffect, useState } from "react";
import { Download, WifiOff } from "lucide-react";
import { registerServiceWorker, useOnline } from "@/lib/pwa";

/*
 * The two PWA affordances a visitor can see, rendered as one strip under the topbar so they never
 * disturb the views' layout. Both are honest by construction:
 *
 * - The offline line states a fact about the network and is not dismissible, because dismissing a
 *   "the data may be stale" warning would hide the thing that matters. Each view still reports its
 *   own fetch failures; this only explains why they started.
 * - Install follows the browser. Chromium fires `beforeinstallprompt` when the app is installable
 *   and hands us the event to call from a user gesture. Safari offers nothing to hook, so no
 *   button is invented there — a fake Install that opens a settings maze is worse than none.
 */

const DISMISS_KEY = "readyhai_install_dismissed_v1";

/** Chromium's install prompt; nothing like it exists in the standards, hence the local shape. */
interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

export function PwaControls() {
  const online = useOnline();
  const [installEvent, setInstallEvent] = useState<BeforeInstallPromptEvent | null>(null);
  const [dismissed, setDismissed] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    // Reading storage can only happen in the browser; until this tick the strip renders nothing,
    // which keeps the first paint identical to the server render.
    const t = window.setTimeout(() => {
      setMounted(true);
      try {
        setDismissed(window.localStorage.getItem(DISMISS_KEY) === "yes");
      } catch {
        setDismissed(false);
      }
    }, 0);
    return () => window.clearTimeout(t);
  }, []);

  useEffect(() => {
    function onBeforeInstallPrompt(e: Event) {
      // The event must be kept: prompt() has to run inside a user gesture.
      e.preventDefault();
      setInstallEvent(e as BeforeInstallPromptEvent);
    }
    window.addEventListener("beforeinstallprompt", onBeforeInstallPrompt);
    return () => window.removeEventListener("beforeinstallprompt", onBeforeInstallPrompt);
  }, []);

  useEffect(() => {
    void registerServiceWorker();
  }, []);

  async function install() {
    const evt = installEvent;
    if (!evt) return;
    setInstallEvent(null);
    await evt.prompt();
    const choice = await evt.userChoice;
    if (choice.outcome === "dismissed") {
      setDismissed(true);
      try {
        window.localStorage.setItem(DISMISS_KEY, "yes");
      } catch {
        /* nowhere to persist; the button simply returns with the next prompt */
      }
    }
  }

  const showInstall = mounted && installEvent !== null && !dismissed;

  if (!showInstall && online) return null;

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-2 border-b border-rh-line bg-rh-raised/50 px-4 py-2 text-xs text-rh-muted">
      {!online ? (
        <p
          id="pwa-offline-strip"
          role="status"
          aria-live="polite"
          data-testid="offline-strip"
          className="flex min-w-0 flex-1 items-start gap-2 text-rh-text"
        >
          <WifiOff className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rh-cond" aria-hidden="true" />
          <span className="min-w-0">
            <span className="font-semibold">Offline.</span> What is on screen is what the app read
            before the connection dropped; nothing has been re-read since, and views report their
            own failed fetches.
          </span>
        </p>
      ) : (
        <p className="min-w-0 flex-1">
          Install ReadyHai to get its own window, its own icon, and the views one tap apart.
        </p>
      )}

      {showInstall ? (
        <button
          id="pwa-install"
          type="button"
          onClick={install}
          className="inline-flex min-h-11 shrink-0 cursor-pointer items-center gap-1.5 rounded-[6px] border border-rh-line bg-rh-surface px-3 text-xs font-medium text-rh-text transition-colors hover:bg-rh-hover focus-visible:outline-2 focus-visible:outline-rh-primary"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Install
        </button>
      ) : null}
    </div>
  );
}

export default PwaControls;
