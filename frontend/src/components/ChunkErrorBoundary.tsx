"use client";

import { Component, type ErrorInfo, type ReactNode } from "react";
import {
  chunkErrorDetail,
  isBrowserOnline,
  isChunkLoadError,
  reloadApp,
  takeChunkAutoReloadTicket,
} from "@/lib/chunk-error";

/* Shared control styles, mirroring SettingsView / ToolboxView (comp 02 GRAPHITE). */
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
const BTN_PRIMARY = `inline-flex min-h-11 sm:min-h-0 items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-bg text-xs font-semibold transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_SECONDARY = `inline-flex min-h-11 sm:min-h-0 items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;

export interface ChunkErrorBoundaryProps {
  children: ReactNode;
  /**
   * Changing this value clears a caught error. The page passes the active view, so switching views
   * after a failure heals the panel without a reload. Compared with `Object.is`.
   */
  resetKey?: unknown;
  /**
   * Spend the session's single automatic reload on a chunk failure. On by one: a view with a missing
   * bundle is dead anyway, and reloading fetches the new `index.html` and therefore the new hashes.
   * The ticket is taken at most once per browser session and never while storage is unreadable, so a
   * broken deploy cannot loop. A second failure in the same session shows the button instead.
   */
  autoReloadOnce?: boolean;
  /**
   * Noun phrase naming the wrapped area, e.g. "the dashboard". It goes straight into the sentence,
   * so a failure says what broke instead of "something went wrong".
   */
  region?: string;
  /** Escape hatch for tests and for hosts that want to observe the reload instead of performing it. */
  reload?: () => void;
}

interface BoundaryState {
  error: unknown;
  /** "chunk" = the bundle could not be fetched (a deploy happened). "render" = a real bug. */
  kind: "chunk" | "render";
  /** Set only after the session ticket was spent, so the copy can promise the reload. */
  autoReloading: boolean;
  /** The `resetKey` this state belongs to; see `getDerivedStateFromProps`. */
  resetKey: unknown;
}

const IDLE: BoundaryState = { error: null, kind: "render", autoReloading: false, resetKey: undefined };

/** Fresh state for a given reset key. */
function idleFor(resetKey: unknown): BoundaryState {
  return { ...IDLE, resetKey };
}

/**
 * Catches a failed lazy-chunk load and recovers honestly.
 *
 * A class is required: `componentDidCatch` has no hook equivalent. It distinguishes two cases and is
 * emphatically not a general "reload" notice:
 *
 * - stale bundle after a redeploy (`ChunkLoadError`, "Failed to load chunk …", dynamic-import
 *   failures, CSS-chunk variants — see `isChunkLoadError`) → "the app was updated under you" plus a
 *   real Reload button, which is the correct primary action because the new document references the
 *   new chunk hashes. It may also spend the session's one automatic reload (see `autoReloadOnce`).
 * - anything else → a differently worded "something broke" panel that never claims an update
 *   happened. The error is still logged, so a real bug stays visible to the operator and to the
 *   console instead of being hidden behind a friendly message.
 *
 * Storage is only ever touched from `componentDidCatch` (a lifecycle, after commit) and from click
 * handlers — never during render, so nothing here can differ between the server and first client
 * paint (React #418).
 */
export class ChunkErrorBoundary extends Component<ChunkErrorBoundaryProps, BoundaryState> {
  override state: BoundaryState = IDLE;

  static getDerivedStateFromError(error: unknown): Partial<BoundaryState> {
    return { error, kind: isChunkLoadError(error) ? "chunk" : "render", autoReloading: false };
  }

  /**
   * `resetKey` clearing an error happens here rather than in `componentDidUpdate` on purpose: a render-
   * phase reset means the fallback for the *previous* view never paints with the new view's name (the
   * old panel would flash "the dashboard could not be loaded" for one frame after switching to Toolbox).
   * While healthy this only records the current key, so children are kept mounted untouched.
   */
  static getDerivedStateFromProps(
    props: ChunkErrorBoundaryProps,
    state: BoundaryState,
  ): Partial<BoundaryState> | null {
    if (Object.is(props.resetKey, state.resetKey)) return null;
    return state.error === null ? { resetKey: props.resetKey } : idleFor(props.resetKey);
  }

  componentDidCatch(error: unknown, info: ErrorInfo): void {
    const chunk = isChunkLoadError(error);
    // Never silent: this boundary sits below the framework's, so without this the only trace of a
    // real bug would be a two-line panel. Kept as console.error, which Next reports in dev too.
    console.error(
      chunk
        ? "[readyhai] stale bundle: a lazily loaded part of the app could not be fetched"
        : "[readyhai] unhandled error in view region",
      error,
      info?.componentStack ?? "",
    );

    // Off-render, single-shot: `takeChunkAutoReloadTicket` writes sessionStorage and only the very
    // first caller in this tab session gets a reload. Everything later falls through to the button.
    // Offline is excluded on purpose — a reload that cannot reach the network loses the page instead
    // of fixing it, and spending the ticket on a doomed reload would leave nothing for when it returns.
    if (
      chunk &&
      this.props.autoReloadOnce !== false &&
      isBrowserOnline() &&
      takeChunkAutoReloadTicket()
    ) {
      this.setState({ autoReloading: true });
      // Let React finish unmounting the broken subtree (and the log above flush) before navigating.
      this.reloadTimer = setTimeout(() => (this.props.reload ?? reloadApp)(), 0);
    }
  }

  /** The scheduled automatic reload, cleared if the boundary unmounts first (view switch, HMR). */
  private reloadTimer: ReturnType<typeof setTimeout> | null = null;

  override componentWillUnmount(): void {
    if (this.reloadTimer !== null) clearTimeout(this.reloadTimer);
  }

  private reset = (): void => {
    this.setState(idleFor(this.props.resetKey));
  };

  private reload = (): void => {
    (this.props.reload ?? reloadApp)();
  };

  render(): ReactNode {
    if (this.state.error === null) return this.props.children;

    // Noun phrase, spliced straight into the sentence: "the dashboard", "the Network lab".
    const area = this.props.region?.trim() || "this part of the app";
    const detail = chunkErrorDetail(this.state.error);
    const isChunk = this.state.kind === "chunk";

    return (
      <div
        role="alert"
        aria-live="assertive"
        data-testid="chunk-error-boundary"
        data-chunk-error={isChunk ? "true" : "false"}
        className="flex min-h-0 flex-1 items-start justify-center overflow-y-auto p-4"
      >
        <div className="w-full max-w-[46rem] min-w-0 rounded-[6px] border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2.5">
          <p className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere">
            {isChunk ? (
              // Stale bundle: name the cause plainly. Never "something went wrong".
              <>
                <span>
                  ReadyHai was updated while this page was open, so {area} could not be loaded.
                </span>
                {this.state.autoReloading ? (
                  <span>Reloading now…</span>
                ) : (
                  <span>Reload to pick up the new version — nothing you logged is lost.</span>
                )}
              </>
            ) : (
              // A real defect: different words, so a genuine bug is never reported as an update.
              <>
                <span>
                  Something broke in {area}. This is a bug, not an update, and the console has the
                  details.
                </span>
                <span>Reload or try again to keep working; the rest of the console still works.</span>
              </>
            )}
          </p>
          {detail ? (
            <p className="rh-rowmsg mt-1 w-full max-w-full min-w-0 overflow-wrap-anywhere">
              <code title={detail}>{detail}</code>
            </p>
          ) : null}
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <button type="button" onClick={this.reload} className={BTN_PRIMARY} data-testid="chunk-error-reload">
              Reload
            </button>
            {isChunk ? null : (
              <button
                type="button"
                onClick={this.reset}
                className={BTN_SECONDARY}
                data-testid="chunk-error-retry"
              >
                Try again
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }
}

export default ChunkErrorBoundary;
