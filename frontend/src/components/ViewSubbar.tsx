"use client";

import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

interface ViewSubbarProps {
  icon?: LucideIcon;
  /** The view's name. One per view; it matches the rail label. */
  title: string;
  /** One short muted line: what this view holds. Not marketing copy. */
  description?: ReactNode;
  /** Count of what is on screen, rendered as a tabular chip. Omit while loading. */
  count?: number;
  /** Noun for the count chip, singular. Pluralised by adding "s". */
  countNoun?: string;
  /** Trailing label override when a plain plural is wrong ("sessions recorded"). */
  countLabel?: string;
  actions?: ReactNode;
  /** Filter/meter row that belongs under the title line rather than beside it. */
  aside?: ReactNode;
}

/**
 * The one subbar idiom every view uses (REVAMP PHASE 5, comp 02 "GRAPHITE, REFINED":
 * dashboard.html/studio.html/toolbox.html all open with the same 44px bar — icon, title,
 * one muted line, a count, then right-aligned actions). Height and padding are fixed so
 * the bar does not jitter between views; only its content changes.
 */
export function ViewSubbar({
  icon: Icon,
  title,
  description,
  count,
  countNoun,
  countLabel,
  actions,
  aside,
}: ViewSubbarProps) {
  const hasCount = typeof count === "number" && (countNoun || countLabel);
  const label =
    countLabel ?? `${count} ${countNoun}${count === 1 ? "" : "s"}`;

  return (
    <div className="flex min-h-11 shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-rh-line bg-rh-surface px-6 py-2.5 text-xs text-rh-muted">
      <div className="flex min-w-0 flex-wrap items-center gap-2.5">
        {Icon ? <Icon className="h-5 w-5 shrink-0 text-rh-primary" aria-hidden="true" /> : null}
        <h2 className="text-base font-bold tracking-[-0.015em] text-rh-text">{title}</h2>
        {description ? <span className="min-w-0 truncate text-[13px] text-rh-muted">{description}</span> : null}
        {hasCount ? (
          <span className="rounded-[6px] bg-rh-raised px-2 py-0.5 text-xs font-medium tabular-nums text-rh-text">
            {label}
          </span>
        ) : null}
        {aside}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
