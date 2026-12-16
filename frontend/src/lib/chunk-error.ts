/**
 * Stale-chunk resilience (A4).
 *
 * What actually happens in production: an operator leaves the console open across a redeploy, the
 * old hashed bundles under `/_next/static/chunks/` are gone, and the next lazily-mounted view dies
 * with `ChunkLoadError: Failed to load chunk /_next/static/chunks/….js`. Nothing on screen explains
 * it and nothing recovers. The honest fix is a reload — a fresh deploy self-heals on reload — plus a
 * loop guard so a genuinely broken deploy cannot reload forever.
 *
 * This module is deliberately dependency-free and side-effect-free on import: no storage or DOM
 * access at module scope, so it is safe to import from a client component during SSR and during the
 * first client paint (React #418 class of bug). Every storage/DOM call sits inside a function that
 * only runs from an event handler or a did-mount lifecycle path.
 */

/** sessionStorage key holding the single permitted automatic reload. */
export const CHUNK_AUTO_RELOAD_KEY = "readyhai_chunk_auto_reload_v1";

/**
 * Message shapes that mean "the code for this view could not be fetched", in any engine:
 * webpack (`Loading chunk 12 failed. (missing: /_next/static/chunks/12.js)`), Turbopack/Next 16
 * (`Failed to load chunk /_next/static/chunks/7021-1a2b.js "404"`), the browsers' own dynamic-import
 * wording, and the CSS-chunk variants. Tested against the lowercased message.
 *
 * Deliberately narrow, because a false positive turns a real bug into a misleading "we updated"
 * notice and an infinite-looking reload prompt:
 * - `chunk` is always a whole word, so "loading chunks of data took too long" does not match;
 * - a bare "failed to load" never matches — an API failure must not be reported as a deploy;
 * - `\b` after `chunk` keeps the css variants explicit rather than catching everything.
 */
export const CHUNK_ERROR_MESSAGE_PATTERNS: readonly RegExp[] = [
  /chunkload(?:error|failederror)/,
  /failed to load (?:css )?chunk/,
  /loading (?:css )?chunk\b/,
  /unable to load (?:css )?chunk\b/,
  /failed to fetch dynamically imported module/,
  /error loading dynamically imported module/,
  /unable to preload css/,
  /importing a module script failed/,
  /failed to load module script/,
];

/** A "failed to load …" that names a Next build asset is a chunk failure in any runtime's words. */
const NEXT_BUILD_ASSET = /\/_next\/(?:static|chunks)\//;

/** Error `name` values that identify a chunk loader failure outright. */
const CHUNK_ERROR_NAMES: readonly string[] = ["chunkloaderror", "chunkloadfailederror"];

/** How far down `error.cause` to look: Next wraps load failures at most a level or two deep. */
const MAX_CAUSE_DEPTH = 6;

interface ChainLink {
  name: string;
  message: string;
}

/** Flattens an error and its `cause` chain into name/message strings without recursing forever. */
function errorChain(error: unknown): ChainLink[] {
  const links: ChainLink[] = [];
  const seen = new Set<unknown>();
  let cursor: unknown = error;
  for (let depth = 0; depth < MAX_CAUSE_DEPTH && cursor !== null && cursor !== undefined; depth += 1) {
    if (seen.has(cursor)) break;
    seen.add(cursor);
    if (typeof cursor === "object") {
      const raw = cursor as Record<string, unknown>;
      links.push({
        name: typeof raw.name === "string" ? raw.name : "",
        message:
          typeof raw.message === "string"
            ? raw.message
            : raw.message === undefined
              ? ""
              : String(raw.message),
      });
      cursor = raw.cause;
      continue;
    }
    links.push({ name: "", message: String(cursor) });
    break;
  }
  return links;
}

function matchesLink(link: ChainLink): boolean {
  const name = link.name.toLowerCase();
  if (CHUNK_ERROR_NAMES.some((n) => name === n)) return true;
  const message = link.message.toLowerCase();
  if (!message) return false;
  if (CHUNK_ERROR_MESSAGE_PATTERNS.some((pattern) => pattern.test(message))) return true;
  return message.includes("failed to load") && NEXT_BUILD_ASSET.test(message);
}

/**
 * True only for "the bundle could not be fetched" failures — the ones a reload fixes.
 * Handles a real `ChunkLoadError`, a plain Error whose message Next/Turbopack wrote, a wrapped
 * `cause`, a rejected string, and CSS-chunk failures. Every other throwable returns false so a real
 * bug keeps its own error surface instead of being mislabelled as an update.
 */
export function isChunkLoadError(error: unknown): boolean {
  if (typeof error === "string") return matchesLink({ name: "", message: error });
  if (!error || (typeof error !== "object" && typeof error !== "function")) return false;
  return errorChain(error).some(matchesLink);
}

const CHUNK_PATH = /\/_next\/[^\s"'`)\]]+/;

/**
 * One short line for the `<code>` chip in the fallback: the missing asset path when the message names
 * one (that is what an operator pastes into a bug report), otherwise the message, whitespace folded
 * and clipped so it can never widen a panel.
 */
export function chunkErrorDetail(error: unknown, maxLength = 180): string {
  const links = errorChain(error);
  const text = (links.find((l) => l.message.trim())?.message ?? "").replace(/\s+/g, " ").trim();
  if (!text) {
    const name = links.find((l) => l.name)?.name ?? "";
    return name.slice(0, maxLength);
  }
  const asset = text.match(CHUNK_PATH)?.[0];
  if (asset) return asset.slice(0, maxLength);
  return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

/**
 * Takes the single automatic-reload ticket for this browser session.
 *
 * Returns true at most once per tab session: the first call writes the flag, every later call refuses.
 * A storage failure returns false, which is the safe direction — with no ticket the UI never reloads on
 * its own and only offers the manual button, so blocked storage can never produce a reload loop.
 *
 * Call this from a did-mount path or an event handler, never during render.
 */
export function takeChunkAutoReloadTicket(): boolean {
  if (typeof window === "undefined") return false;
  try {
    if (window.sessionStorage.getItem(CHUNK_AUTO_RELOAD_KEY)) return false;
    window.sessionStorage.setItem(CHUNK_AUTO_RELOAD_KEY, String(Date.now()));
    return true;
  } catch {
    return false;
  }
}

/** True when this session already spent its automatic reload. Read-only; safe anywhere off-render. */
export function chunkAutoReloadUsed(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return Boolean(window.sessionStorage.getItem(CHUNK_AUTO_RELOAD_KEY));
  } catch {
    return true;
  }
}

/**
 * Best-effort online check, used to hold back the automatic reload.
 *
 * Reloading while the browser is offline does not fetch the new bundle: the navigation fails and the
 * operator loses the page they were reading — strictly worse than a panel with a Reload button. So an
 * automatic reload only happens when the browser believes it has a connection. Unknown (no
 * `navigator.onLine`, or a browser that throws) counts as online so behaviour stays as before.
 *
 * Off-render only: call from a lifecycle or handler, never during render (React #418).
 */
export function isBrowserOnline(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.navigator?.onLine !== false;
  } catch {
    return true;
  }
}

/**
 * Reloads the page, which is the correct primary action: the document re-fetches `index.html`, so it
 * references the *new* chunk hashes and the missing bundle resolves. `location.reload(true)` is
 * deprecated and ignored by browsers, so it is not used.
 */
export function reloadApp(): void {
  if (typeof window === "undefined") return;
  try {
    window.location.reload();
  } catch {
    // Sandboxed hosts where reload() throws: re-navigating to the same href still re-fetches HTML.
    try {
      window.location.assign(window.location.href);
    } catch {
      // Nothing left to try; the manual button is still on screen for the operator.
    }
  }
}
