"use client";

/**
 * The evidence panel behind the provenance line (comp 02 GRAPHITE).
 *
 * A dense row has room for one honest sentence about what the verifier replayed and what came back.
 * The rest of the replay record — k, the attempts that actually ran, the status that answered, the
 * source the replay hit, when it ran, the verifier's note — used to be lost to truncation. This
 * panel carries those fields so the collapsed line stays scannable and the detail is one click
 * away.
 *
 * Rules it keeps:
 *   - rows are `.rh-kv` pairs; a field the backend did not report is drawn with `.rh-ne` ("—" plus
 *     the reason), never as a made-up 0 or a bare dash;
 *   - text comes from props only. Nothing here reads localStorage, a cache, or the clock during
 *     render: the relative age is derived from a `replayedAt` prop and the deferred `useNow` state,
 *     so server HTML and the first client render agree (the React #418 class of bug);
 *   - non-modal disclosure: no focus trap, no `role="dialog"`, no scroll lock, no portal. Escape and
 *     any pointer press outside the line close it, and the caller decides whether focus goes back.
 */

import { useEffect, type RefObject } from "react";
import type { CaseVerification } from "@/types/agent";
import { formatAge, useNow } from "./ui";

/** One label/value row of the panel. */
export interface ProvenanceField {
  /** Stable id for the row, so hosts can assert on a single field. */
  id: string;
  /** Uppercase micro label (`.rh-kv__k`). */
  k: string;
  /** The value, or null when it was not reported. */
  v: string | null;
  /** Why the value is missing; shown under the "—" when `v` is null. */
  caption?: string;
  /** Optional tone class (e.g. `text-rh-go`), appended to `.rh-kv__v`. Colours stay verdict tokens. */
  tone?: string;
  /** `title` text for the row, e.g. the absolute time behind a relative age. */
  title?: string;
}

/** Everything a host can tell the panel about where a finding came from. */
export interface ProvenanceDetailInput {
  /** The case this finding came from, e.g. "TC-012". */
  caseId?: string | null;
  /** k-replay record from the verifier; null when the finding was not replayed. */
  verification?: CaseVerification | null;
  /** What the replay reproduced against (endpoint or curl). Only the host knows it, so it is a prop. */
  source?: string | null;
  /** Epoch ms the replay ran. A prop only: the panel never reads a clock of its own. */
  replayedAt?: number | null;
  /** Extra line the verifier carried on the record; `verification.note` is used when absent. */
  note?: string | null;
  /** Host-supplied fields appended to the panel (e.g. environment, target) — props, never guesses. */
  extra?: Record<string, string | number | null | undefined> | null;
  /** The collapsed sentence, repeated whole so it is readable when the row was truncated. */
  summary?: string | null;
  /** Tone class for the verdict row. */
  verdictTone?: string;
}

/** Trimmed string or null, so an empty field is never printed as `""` or `"undefined"`. */
function str(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

/** Reported number or null; a missing count must not become 0. */
function num(value: unknown): string | null {
  return typeof value === "number" && Number.isFinite(value) ? String(value) : null;
}

/**
 * True when the panel would say something the collapsed line does not already say. `ProvenanceLine`
 * uses this to decide whether to put a trigger on the line at all: with nothing behind it the line
 * stays plain text, so there is never a dead click target.
 */
export function hasProvenanceDetail(input: ProvenanceDetailInput): boolean {
  const verifierNote = str(input.verification?.note);
  if (input.verification != null) return true;
  if (input.replayedAt != null && Number.isFinite(input.replayedAt)) return true;
  if (str(input.source)) return true;
  if (str(input.note) || verifierNote) return true;
  if (input.extra) return Object.values(input.extra).some((v) => num(v) !== null || str(v) !== null);
  return false;
}

/**
 * The fields a replay record carries, in the order an operator reads them: what was planned, what
 * ran, what reproduced, what answered, against what, when. A field that was not reported still gets
 * a row — the row is where "we have not measured this" is said.
 */
export function provenanceFields(input: ProvenanceDetailInput): ProvenanceField[] {
  const v: CaseVerification | null = input.verification ?? null;
  const rows: ProvenanceField[] = [
    { id: "verdict", k: "verdict", v: str(v?.verdict), caption: "no replay on record", tone: input.verdictTone },
    { id: "planned-k", k: "planned k", v: num(v?.k), caption: "not recorded" },
    { id: "replayed", k: "replayed", v: num(v?.completed), caption: "not recorded" },
    { id: "reproduced", k: "reproduced", v: num(v?.reproduced), caption: "not recorded" },
  ];

  const original = str(v?.original_status);
  const final = str(v?.final_status);
  rows.push(
    original || final
      ? { id: "status", k: "status", v: `${original ?? "—"} → ${final ?? "—"}` }
      : { id: "status", k: "status", v: null, caption: "no status recorded" },
  );

  rows.push({ id: "source", k: "source", v: str(input.source), caption: "not recorded" });

  const ts = input.replayedAt;
  if (ts != null && Number.isFinite(ts)) {
    // `ProvenancePopover` replaces this placeholder with the deferred `useNow` age; until then the
    // absolute time is what is on screen, and it is the same value on server and client.
    rows.push({
      id: "replayed-at",
      k: "replayed at",
      v: new Date(ts).toISOString(),
      title: new Date(ts).toLocaleString(),
    });
  } else {
    rows.push({ id: "replayed-at", k: "replayed at", v: null, caption: "no replay timestamp" });
  }

  rows.push({
    id: "probe",
    k: "probe",
    v: str(input.caseId) ? `#${str(input.caseId)}` : null,
    caption: "no probe id recorded",
  });

  const note = str(input.note) ?? str(v?.note);
  rows.push({ id: "note", k: "note", v: note, caption: "verifier left no note" });

  if (input.extra) {
    for (const [key, value] of Object.entries(input.extra)) {
      const text = num(value) ?? str(value);
      rows.push({ id: `extra-${key}`, k: key, v: text, caption: "not reported" });
    }
  }

  const summary = str(input.summary);
  if (summary) rows.push({ id: "verification", k: "verification", v: summary });
  return rows;
}

/** Things a pointer press can put the caret on. Decides whether the closing press needs rescuing. */
const FOCUSABLE =
  'button, a[href], input, select, textarea, summary, label, [tabindex]:not([tabindex="-1"]), [contenteditable="true"]';

/** Host element for the disclosure: pointer presses inside it keep the panel open. */
interface ProvenancePopoverProps extends ProvenanceDetailInput {
  /** Must match the trigger's `aria-controls`. */
  id: string;
  /** The trigger and this panel live inside it; a press outside it closes the panel. */
  containerRef: RefObject<HTMLElement | null>;
  /** Closes the disclosure; `restoreFocus` asks the caller to hand focus back to the trigger. */
  onClose: (opts?: { restoreFocus?: boolean }) => void;
}

/**
 * The panel. Mounted only while open, which is why it is its own module: the age row needs `useNow`,
 * and a clock would otherwise run on every collapsed row of a fifty-finding list.
 */
export function ProvenancePopover({ id, containerRef, onClose, ...input }: ProvenancePopoverProps) {
  const now = useNow();

  useEffect(() => {
    const host = containerRef.current;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      // Escape belongs to whatever has focus. If the caret sits in a control outside this row (a
      // search field, another panel), that surface keeps the key and this disclosure stays open.
      const target = event.target as Node | null;
      const inside = !!target && !!host && host.contains(target);
      const nowhere = !document.activeElement || document.activeElement === document.body;
      if (!inside && !nowhere) return;
      onClose({ restoreFocus: true });
    };
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (target && host && host.contains(target)) return;
      // Focus returns to the trigger only when the press left the caret nowhere (a press on static
      // text). If it hit something focusable, the browser is about to move focus there and taking it
      // back would fight the operator.
      const rescued = target instanceof Element ? target.closest(FOCUSABLE) : null;
      onClose({ restoreFocus: !rescued });
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [containerRef, onClose]);

  const rows = provenanceFields(input).map((row): ProvenanceField => {
    if (row.id !== "replayed-at" || input.replayedAt == null) return row;
    return { ...row, v: formatAge(now - input.replayedAt), title: new Date(input.replayedAt).toLocaleString() };
  });

  return (
    <div
      id={id}
      data-testid="provenance-detail"
      className="mt-1.5 w-full max-w-[min(28rem,100%)] overflow-hidden rounded-md border border-rh-line bg-rh-raised px-2.5 py-1 shadow-popover"
    >
      {rows.map((row) => (
        <div className="rh-kv" key={row.id} data-testid={`provenance-field-${row.id}`} title={row.title}>
          <span className="rh-kv__k">{row.k}</span>
          {row.v === null ? (
            <span className="rh-ne">
              <span className="rh-ne__value">—</span>
              <span className="rh-ne__caption">{row.caption ?? "not recorded"}</span>
            </span>
          ) : (
            <span className={`rh-kv__v ${row.tone ?? ""}`.trim()}>{row.v}</span>
          )}
        </div>
      ))}
    </div>
  );
}

export default ProvenancePopover;
