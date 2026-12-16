"use client";

/**
 * One place for the "which modifier key does this visitor's OS use" question, so the command
 * palette and the key legend never disagree about what to print.
 */

export const COMMAND_GLYPH = "\u2318"; // ⌘

/** Mac-style glyph on Apple platforms, the word "Ctrl" everywhere else. */
export function platformModifier(ua: string): string {
  return /Mac|iPhone|iPad|iPod/i.test(ua) ? COMMAND_GLYPH : "Ctrl";
}

/**
 * React side of the same question: false-safe on the server (so hydration matches), the real
 * modifier once mounted. Anything that prints a shortcut to a visitor uses this.
 */
import { useEffect, useState } from "react";

export function usePlatformModifier(): string {
  const [mod, setMod] = useState("Ctrl");
  useEffect(() => {
    // Deferred: a synchronous setState in an effect body cascades a render.
    const t = window.setTimeout(() => setMod(platformModifier(navigator.userAgent)), 0);
    return () => window.clearTimeout(t);
  }, []);
  return mod;
}
