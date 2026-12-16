"use client";

import { Columns2, Rows3 } from "lucide-react";
import { setPref, usePrefs, type Density } from "@/lib/prefs";

/**
 * The density header toggle: how much vertical space a row claims. It persists, and applies
 * before the next paint through the bootstrap script in the layout. (Theme moved to the topbar's
 * own toggle in phase 1B; motion lives there too.)
 */

const BTN =
  "inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-[6px] border border-rh-line bg-rh-raised/40 text-rh-muted transition-colors hover:bg-rh-raised hover:text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary";

export function QuickToggles() {
  const prefs = usePrefs();
  const compact = prefs.density === "compact";
  const DensityIcon = compact ? Rows3 : Columns2;

  const nextDensity = () => setPref("density", (compact ? "comfortable" : "compact") satisfies Density);

  return (
    // Hidden below md: the same two controls are on the Settings page, and at tablet
    // width the header has no room for them.
    <div className="hidden items-center gap-2 md:flex">
      <button
        type="button"
        className={BTN}
        onClick={nextDensity}
        title={compact ? "Compact rows. Click for comfortable spacing." : "Comfortable rows. Click for compact spacing."}
        aria-label={`Row density: ${prefs.density}`}
      >
        <DensityIcon className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </div>
  );
}
