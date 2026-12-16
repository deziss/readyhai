import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Offline | ReadyHai",
  robots: { index: false },
};

/**
 * What a navigation lands on when the service worker cannot reach the server.
 *
 * It says one true thing: the app could not be reached, so nothing here can be trusted as
 * current. It deliberately shows no cached verdicts — a security console that quietly replays an
 * old result is worse than one that admits it is offline. Server component on purpose: it must
 * render from the precached shell with no JS.
 */
export default function OfflinePage() {
  return (
    <main
      className="flex min-h-dvh flex-col items-center justify-center gap-4 bg-rh-bg px-6 text-center text-rh-text"
      style={{ paddingTop: "env(safe-area-inset-top)", paddingBottom: "env(safe-area-inset-bottom)" }}
    >
      <p className="text-micro uppercase tracking-widest text-rh-faint">ReadyHai</p>
      <h1 className="text-2xl font-semibold tracking-[-0.01em]">You are offline</h1>
      <p className="max-w-md text-ui text-rh-muted">
        ReadyHai could not reach the server, so no verdict, scan or finding is shown. Results are
        never replayed from storage: an out-of-date security answer is worse than none.
      </p>
      <p className="max-w-md text-xs text-rh-faint">
        Reconnect and reload. Anything already open in another tab keeps the timestamp it was read
        at.
      </p>
      {/* Link still emits a real href, so the retry works even with JS unavailable. */}
      <Link
        href="/"
        className="mt-2 inline-flex min-h-11 items-center rounded-[6px] bg-rh-primary px-4 text-ui font-semibold text-rh-on-primary"
      >
        Try again
      </Link>
    </main>
  );
}
