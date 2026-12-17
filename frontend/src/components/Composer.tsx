"use client";

import { useState, useEffect, useRef, useCallback } from "react";
import {
  Bot,
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileCode,
  Globe,
  Layers,
  ListPlus,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  Zap,
} from "lucide-react";
import type { DiscoveredTarget, ModelTier, SynthesizedDirectives } from "@/types/agent";
import { apiRequest, useApiTokenVersion } from "@/lib/api";
import { copyTextSafely } from "@/lib/clipboard";

export const MAX_DIRECTIVES_BYTES = 32768;
export const MAX_CUSTOM_INSTRUCTIONS_BYTES = MAX_DIRECTIVES_BYTES;

interface ComposerProps {
  target: string;
  setTarget: (url: string) => void;
  specUrl: string;
  setSpecUrl: (url: string) => void;
  directives: string;
  setDirectives: (d: string) => void;
  profile: string;
  setProfile: (p: string) => void;
  maxSteps: number;
  setMaxSteps: (n: number) => void;
  onDiscover: () => Promise<void>;
  isDiscovering: boolean;
  onCrawl?: () => Promise<void>;
  isCrawling?: boolean;
  discoveredData: DiscoveredTarget | null;
  onLaunch: () => Promise<void>;
  isRunning: boolean;
  thinking: boolean;
  setThinking: (t: boolean) => void;
  modelTier: ModelTier;
  setModelTier: (tier: ModelTier) => void;
  thinkingBudget: number;
  setThinkingBudget: (b: number) => void;
  onOpenAgentHistory?: () => void;
  onQueueTask?: () => Promise<void> | void;
  onOrchestrateAll?: () => Promise<void> | void;
  isQueueing?: boolean;
  isOrchestrating?: boolean;
}

type Mode = "autonomous" | "adversarial" | "contract";

const MODES: { id: Mode; label: string; icon: typeof Zap }[] = [
  { id: "autonomous", label: "Autonomous QA", icon: Zap },
  { id: "adversarial", label: "Adversarial & auth", icon: ShieldAlert },
  { id: "contract", label: "Contract & spec", icon: FileCode },
];

const STEP_PRESETS = [5, 10, 15, 25, 50];

const TIERS: { id: ModelTier; label: string; tokens: string; tokensNum: number; desc: string }[] = [
  { id: "low", label: "Low", tokens: "1k", tokensNum: 1024, desc: "Fastest planning: reconnaissance and smoke checks" },
  { id: "medium", label: "Med", tokens: "4k", tokensNum: 4096, desc: "Quick planning for standard QA and contract checks" },
  {
    id: "high",
    label: "High",
    tokens: "8k",
    tokensNum: 8192,
    desc: "Recommended: deep OWASP and boundary planning at a good speed, best fit for small and flash models",
  },
  {
    id: "max",
    label: "Max",
    tokens: "16k",
    tokensNum: 16384,
    desc: "Exhaustive mutation and state-invariant planning; planner calls take noticeably longer",
  },
  {
    id: "max_pro",
    label: "Max Pro",
    tokens: "32k",
    tokensNum: 32768,
    desc: "Largest reasoning budget for frontier models; slowest planning",
  },
];

const QUICK_TARGETS = ["https://example.com", "https://api.example.com", "http://localhost:3000"];

const FIELD = "rounded-sm border border-rh-line bg-rh-bg px-3 py-2 text-ui text-rh-text placeholder:text-rh-muted";
const LABEL = "text-ui font-medium text-rh-text";
const SECONDARY_BTN =
  "inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-sm border border-rh-line px-3 py-2 text-ui font-medium text-rh-text hover:bg-rh-raised disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent";

export function generateDefaultDirectives(
  mode: Mode,
  target: string,
  discoveredData: DiscoveredTarget | null
): SynthesizedDirectives {
  const host = (() => {
    try {
      return new URL(target).hostname || "target";
    } catch {
      return target || "target";
    }
  })();

  const routes = discoveredData?.routes || [];
  const hasApi = routes.some((r) => r.is_api || r.path.startsWith("/api"));

  if (mode === "adversarial") {
    return {
      focus_areas: [
        hasApi ? "BOLA on API endpoints" : "BOLA / Tenant Isolation",
        "IDOR on Object Identifiers",
        "Prompt Injection Canaries",
        "Auth Boundaries & Session Hijacking",
        "JWT Algorithm Confusion",
      ],
      boundary_rules: [
        `Stay within scope of ${host}`,
        "Non-destructive fuzzing only; skip DELETE operations",
        "Rate-limit safe probes to prevent denial of service",
      ],
      rules_of_engagement:
        "Focus heavily on authorization bypass, BOLA, IDOR, token forgery, and prompt injection canaries.",
      canary_token: "CANARY_ADV_9F2B",
    };
  }

  if (mode === "contract") {
    return {
      focus_areas: [
        "OpenAPI Schema Compliance",
        "Boundary Values & Off-By-One",
        "Negative JSON Deserialization",
        "HTTP Status Code Invariants",
        "Content-Type Validation",
      ],
      boundary_rules: [
        `Strict adherence to ${host} schema paths`,
        "Do not mutate parameter types outside schema specs",
        "Monitor 4xx/5xx leaks",
      ],
      rules_of_engagement:
        "Focus on OpenAPI contract compliance, boundary values, negative JSON parsing, and HTTP status codes.",
      canary_token: "CANARY_SPEC_4D8A",
    };
  }

  // autonomous mode
  return {
    focus_areas: [
      "BOLA & Privilege Escalation",
      "IDOR & Access Control",
      "Prompt Injections & Guardrails",
      "Auth Boundaries",
      "Resilience & Rate Limiting",
    ],
    boundary_rules: [
      `Stay within discovered routes on ${host}`,
      "Safeguard production state",
      "Zero downtime fuzzing",
    ],
    rules_of_engagement: "Strict QA and verify resilience, contracts, and authz",
    canary_token: "CANARY_AUTO_1C7E",
  };
}

export function formatSynthesizedDirectives(directives: SynthesizedDirectives): string {
  const parts: string[] = [];
  if (directives.rules_of_engagement) {
    parts.push(directives.rules_of_engagement);
  }
  if (directives.focus_areas && directives.focus_areas.length > 0) {
    parts.push(`Focus: ${directives.focus_areas.join(", ")}`);
  }
  if (directives.boundary_rules && directives.boundary_rules.length > 0) {
    parts.push(`Boundaries: ${directives.boundary_rules.join(", ")}`);
  }
  if (directives.canary_token) {
    parts.push(`Canary: ${directives.canary_token}`);
  }
  return parts.join("\n");
}

export interface AutonomousDirectivesEngineProps {
  target: string;
  specUrl?: string;
  activeMode: Mode;
  discoveredData: DiscoveredTarget | null;
  directives: string;
  setDirectives: (d: string) => void;
}

export function AutonomousDirectivesEngine({
  target,
  specUrl,
  activeMode,
  discoveredData,
  directives: _directives,
  setDirectives,
}: AutonomousDirectivesEngineProps) {
  const [synthesized, setSynthesized] = useState<SynthesizedDirectives>(() =>
    generateDefaultDirectives(activeMode, target, discoveredData)
  );
  const [isSynthesizing, setIsSynthesizing] = useState(false);
  const tokenVersion = useApiTokenVersion();

  const synthesize = useCallback(
    async (modeToUse: Mode = activeMode) => {
      // Defer state writes off the synchronous effect call-stack (react-hooks
      // "no synchronous setState in effects"); one microtask later is identical
      // for the user and avoids the cascading-render pattern.
      await Promise.resolve();
      setIsSynthesizing(true);
      // Optimistic in-memory default for this mode/target while the request is
      // in flight; the server result (or this same shape on failure) lands below.
      const fallback = generateDefaultDirectives(modeToUse, target, discoveredData);
      setSynthesized(fallback);
      setDirectives(formatSynthesizedDirectives(fallback));
      try {
        const res = await apiRequest<SynthesizedDirectives>("/api/agent/directives/synthesize", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target: target || "http://localhost:3000",
            spec_url: specUrl || null,
            mode: modeToUse,
            discovered_routes: discoveredData?.routes || [],
          }),
          label: "Synthesize directives",
        });

        if (res.ok && res.data && (res.data.focus_areas || res.data.rules_of_engagement)) {
          const loaded: SynthesizedDirectives = {
            focus_areas: Array.isArray(res.data.focus_areas) ? res.data.focus_areas : [],
            boundary_rules: Array.isArray(res.data.boundary_rules) ? res.data.boundary_rules : [],
            rules_of_engagement:
              res.data.rules_of_engagement ||
              generateDefaultDirectives(modeToUse, target, discoveredData).rules_of_engagement,
            canary_token: res.data.canary_token,
          };
          setSynthesized(loaded);
          setDirectives(formatSynthesizedDirectives(loaded));
        } else {
          const fallback = generateDefaultDirectives(modeToUse, target, discoveredData);
          setSynthesized(fallback);
          setDirectives(formatSynthesizedDirectives(fallback));
        }
      } catch {
        const fallback = generateDefaultDirectives(modeToUse, target, discoveredData);
        setSynthesized(fallback);
        setDirectives(formatSynthesizedDirectives(fallback));
      } finally {
        setIsSynthesizing(false);
      }
    },
    [activeMode, target, specUrl, discoveredData, setDirectives]
  );

  // synthesize() defers every state write past an `await` (see above), so this
  // effect never sets state synchronously; the rule cannot see across the
  // async callback scope.
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    synthesize(activeMode);
  }, [synthesize, tokenVersion]);

  return (
    <div className="flex flex-col gap-3 rounded-sm border border-rh-line bg-rh-bg/40 p-3.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-rh-primary" aria-hidden="true" />
          <h3 className="text-ui font-semibold text-rh-text">Autonomous Directives</h3>
          <span className="rounded-sm bg-rh-primary/10 px-1.5 py-0.5 text-[10px] font-medium text-rh-primary">
            Auto-Engine
          </span>
        </div>
        <button
          id="btn-synthesize-directives"
          type="button"
          aria-label="Synthesize Directives"
          onClick={() => synthesize(activeMode)}
          disabled={isSynthesizing}
          title="Re-synthesize directives from target surface and posture"
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-sm border border-rh-line bg-rh-surface px-2.5 py-1 text-xs font-medium text-rh-text hover:bg-rh-raised disabled:cursor-not-allowed disabled:opacity-50"
        >
          {isSynthesizing ? (
            <>
              <Loader2 className="h-3 w-3 animate-spin text-rh-primary" aria-hidden="true" />
              Synthesizing...
            </>
          ) : (
            <>
              <RefreshCw className="h-3 w-3 text-rh-primary" aria-hidden="true" />
              Synthesize Directives
            </>
          )}
        </button>
      </div>

      {/* Rules of Engagement */}
      <div className="rounded-sm border border-rh-line bg-rh-surface p-2.5 text-xs text-rh-text leading-relaxed">
        <span className="mb-1 block text-[11px] font-medium text-rh-muted">Rules of engagement</span>
        <p className="font-mono text-ui">{synthesized.rules_of_engagement}</p>
      </div>

      {/* Active Focus Pills */}
      <div className="flex flex-col gap-1.5">
        <span className="text-xs font-medium text-rh-muted">Active Focus Areas</span>
        <div className="flex flex-wrap gap-1.5" role="list" aria-label="Active focus areas">
          {synthesized.focus_areas.map((focus) => (
            <span
              key={focus}
              role="listitem"
              className="inline-flex items-center gap-1.5 rounded-full border border-rh-primary/30 bg-rh-primary/10 px-2.5 py-0.5 text-xs font-medium text-rh-text"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-rh-primary" aria-hidden="true" />
              {focus}
            </span>
          ))}
        </div>
      </div>

      {/* Boundary Rules */}
      <div className="flex flex-col gap-1.5">
        <span className="text-xs font-medium text-rh-muted">Boundary Rules</span>
        <ul className="flex flex-col gap-1 text-xs text-rh-muted" aria-label="Boundary rules">
          {synthesized.boundary_rules.map((rule, idx) => (
            <li key={idx} className="flex items-center gap-1.5 text-xs text-rh-text">
              <Shield className="h-3.5 w-3.5 shrink-0 text-rh-cond" aria-hidden="true" />
              <span>{rule}</span>
            </li>
          ))}
        </ul>
      </div>

      {/* Canary Token (if available) */}
      {synthesized.canary_token && (
        <div className="flex items-center justify-between gap-2 rounded-sm border border-rh-line bg-rh-surface/80 px-2.5 py-1 text-xs">
          <span className="text-rh-muted">Canary token:</span>
          <span className="font-mono font-medium text-rh-info">{synthesized.canary_token}</span>
        </div>
      )}
    </div>
  );
}

/**
 * The agent command center. The header and mode switch are pinned at the top, the Launch button is
 * pinned at the bottom, and only the controls in between scroll, so nothing can be pushed out of reach.
 */
export function Composer({
  target,
  setTarget,
  specUrl,
  setSpecUrl,
  directives,
  setDirectives,
  profile,
  setProfile,
  maxSteps,
  setMaxSteps,
  onDiscover,
  isDiscovering,
  onCrawl,
  isCrawling,
  discoveredData,
  onLaunch,
  isRunning,
  thinking,
  setThinking,
  modelTier,
  setModelTier,
  thinkingBudget,
  setThinkingBudget,
  onOpenAgentHistory,
  onQueueTask,
  onOrchestrateAll,
  isQueueing = false,
  isOrchestrating = false,
}: ComposerProps) {
  const [activeMode, setActiveMode] = useState<Mode>("autonomous");
  const [requesterIpInfo, setRequesterIpInfo] = useState<{
    egress_public_ip: string;
    ip_type: string;
    allowlist_guidance: string;
  } | null>(null);
  const [copiedIp, setCopiedIp] = useState(false);
  const [settingsMinimized, setSettingsMinimized] = useState(false);
  const modeRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const [isCustomSteps, setIsCustomSteps] = useState(!STEP_PRESETS.includes(maxSteps));
  const [customInputValue, setCustomInputValue] = useState(String(maxSteps));

  const tierDisplayName =
    {
      low: "Low",
      medium: "Medium",
      high: "High",
      max: "Max",
      max_pro: "Max Pro",
    }[modelTier] || "High";
  const tierDesc = TIERS.find((t) => t.id === modelTier)?.desc;

  // not in an effect, so there is no extra cascading render).
  const [syncedMaxSteps, setSyncedMaxSteps] = useState(maxSteps);
  if (syncedMaxSteps !== maxSteps) {
    setSyncedMaxSteps(maxSteps);
    setCustomInputValue(String(maxSteps));
    if (!STEP_PRESETS.includes(maxSteps)) {
      setIsCustomSteps(true);
    }
  }

  const tokenVersion = useApiTokenVersion();

  useEffect(() => {
    let cancelled = false;
    apiRequest<{ egress_public_ip: string; ip_type: string; allowlist_guidance: string }>(
      "/api/agent/requester-ip",
      { label: "Requester IP lookup" }
    ).then((r) => {
      if (cancelled) return;
      // No fallback IP: if the lookup failed the IP is simply unknown.
      setRequesterIpInfo(r.ok && r.data ? r.data : null);
    });
    return () => {
      cancelled = true;
    };
  }, [tokenVersion]);

  function handleModeChange(mode: Mode) {
    setActiveMode(mode);
    const synth = generateDefaultDirectives(mode, target, discoveredData);
    setDirectives(formatSynthesizedDirectives(synth));
  }

  // Arrow keys move between modes (roving tabindex), as expected for a radio group.
  function handleModeKeyDown(e: React.KeyboardEvent, index: number) {
    let next: number;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (index + 1) % MODES.length;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (index - 1 + MODES.length) % MODES.length;
    else return;
    e.preventDefault();
    handleModeChange(MODES[next].id);
    modeRefs.current[next]?.focus();
  }

  return (
    <section
      aria-label="Agent command center"
      className="rh-bento-card rh-specular flex flex-col overflow-hidden rounded-md border border-rh-line bg-rh-surface lg:h-full lg:min-h-0"
    >
      {/* Pinned top: title and mode switch */}
      <div className="flex shrink-0 flex-col gap-2 border-b border-rh-line p-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-rh-text">Agent command center</h2>
          {onOpenAgentHistory && (
            <button
              id="btn-goto-qa-reports-top"
              type="button"
              onClick={onOpenAgentHistory}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-sm border border-rh-line px-2.5 py-1 text-xs font-medium text-rh-text hover:bg-rh-raised"
              title="Open QA agent reports and run history"
            >
              <Bot className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
              QA agent reports
            </button>
          )}
        </div>

        <div
          role="radiogroup"
          aria-label="Testing mode"
          className="@container flex items-center gap-1 rounded-sm border border-rh-line bg-rh-bg p-1"
        >
          {MODES.map((mode, i) => {
            const isSelected = activeMode === mode.id;
            const Icon = mode.icon;
            return (
              <button
                key={mode.id}
                ref={(el) => {
                  modeRefs.current[i] = el;
                }}
                type="button"
                role="radio"
                aria-checked={isSelected}
                tabIndex={isSelected ? 0 : -1}
                onClick={() => handleModeChange(mode.id)}
                onKeyDown={(e) => handleModeKeyDown(e, i)}
                title={mode.label}
                className={`flex min-w-0 flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-sm border px-2 py-1 text-xs font-medium transition-colors ${
                  isSelected
                    ? "border-rh-primary bg-rh-raised text-rh-text"
                    : "border-transparent text-rh-muted hover:text-rh-text"
                }`}
              >
                <Icon className={`hidden h-3.5 w-3.5 shrink-0 @md:block ${isSelected ? "text-rh-primary" : ""}`} aria-hidden="true" />
                <span className="truncate">{mode.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Scrolling controls. From 1024px up this is the only part of the panel that scrolls; when the columns stack, the page scrolls instead. */}
      {/* `relative` keeps the visually hidden radio inputs inside this scroller instead of growing the page. */}
      <div className="relative flex flex-col gap-3 p-3 lg:min-h-0 lg:flex-1 lg:overflow-y-auto">
        {/* Target */}
        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="composer-target-url" className={LABEL}>
              Target URL
            </label>
            <div className="flex min-w-0 items-center gap-2">
              {discoveredData && (
                <span className="truncate rounded-sm bg-rh-info/10 px-2 py-0.5 text-micro font-medium text-rh-info">
                  {discoveredData.app_architecture || (discoveredData.is_spa ? "SPA shell detected" : "Architecture not reported")} ·{" "}
                  {discoveredData.count} routes
                </span>
              )}
              <div
                className="inline-flex min-w-0 items-center gap-1.5 rounded-sm border border-rh-line bg-rh-bg px-2 py-0.5 text-micro"
                title={
                  requesterIpInfo?.allowlist_guidance ||
                  `Requester public IP (${requesterIpInfo?.ip_type || "egress"}). Allowlist this address if the target is on a private network or AWS VPC.`
                }
              >
                <span className="shrink-0 text-rh-muted">your ip:</span>
                <span className="truncate font-mono text-rh-text">
                  {requesterIpInfo?.egress_public_ip || "unknown"}
                </span>
                <button
                  type="button"
                  disabled={!requesterIpInfo?.egress_public_ip}
                  onClick={async () => {
                    const ip = requesterIpInfo?.egress_public_ip;
                    if (!ip) return;
                    if (!(await copyTextSafely(ip, "The IP address"))) return;
                    setCopiedIp(true);
                    setTimeout(() => setCopiedIp(false), 2000);
                  }}
                  aria-label="Copy IP address"
                  title={copiedIp ? "Copied!" : "Copy IP address"}
                  className="inline-flex h-4 w-4 shrink-0 cursor-pointer items-center justify-center rounded-sm text-rh-muted transition-colors hover:bg-rh-raised hover:text-rh-text disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {copiedIp ? (
                    <Check className="h-3 w-3 text-rh-go" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3 w-3" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
          </div>
          <div className="flex flex-col gap-1.5 sm:flex-row sm:items-center">
            <input
              id="composer-target-url"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://api.example.com or http://localhost:3000"
              spellCheck={false}
              className={`${FIELD} min-w-0 flex-1 font-mono placeholder:font-sans`}
            />
            <div className="flex shrink-0 items-center gap-1.5">
              <button
                id="composer-btn-discover"
                type="button"
                onClick={onDiscover}
                disabled={isDiscovering || isCrawling || isRunning}
                title="Quick inspection of the target and its architecture"
                className={SECONDARY_BTN}
              >
                {isDiscovering ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-rh-primary" aria-hidden="true" />
                    Probing...
                  </>
                ) : (
                  <>
                    <Search className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
                    Discover
                  </>
                )}
              </button>
              <button
                id="composer-btn-crawl"
                type="button"
                onClick={onCrawl}
                disabled={isCrawling || isDiscovering || isRunning}
                title="Crawl the site to map real internal links and forms"
                className={SECONDARY_BTN}
              >
                {isCrawling ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-rh-primary" aria-hidden="true" />
                    Crawling...
                  </>
                ) : (
                  <>
                    <Globe className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
                    Crawl site
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="flex flex-nowrap items-center gap-1 overflow-x-auto" role="group" aria-label="Example targets">
            <span className="shrink-0 text-micro text-rh-muted">Try</span>
            {QUICK_TARGETS.map((url) => (
              <button
                key={url}
                type="button"
                onClick={() => setTarget(url)}
                className="shrink-0 cursor-pointer whitespace-nowrap rounded-sm border border-rh-line bg-rh-bg px-1.5 py-px font-mono text-micro text-rh-muted hover:text-rh-text"
              >
                {url}
              </button>
            ))}
          </div>
        </div>

        {/* Spec and focus */}
        <div className="flex flex-col gap-1.5">
          <label htmlFor="composer-spec-url" className={LABEL}>
            OpenAPI spec URL <span className="font-normal text-rh-muted">(optional)</span>
          </label>
          <input
            id="composer-spec-url"
            type="text"
            value={specUrl}
            onChange={(e) => setSpecUrl(e.target.value)}
            placeholder="/openapi.json, or leave blank to auto-discover"
            spellCheck={false}
            className={`${FIELD} font-mono placeholder:font-sans`}
          />
        </div>

        {/* Autonomous Directives Engine */}
        <AutonomousDirectivesEngine
          target={target}
          specUrl={specUrl}
          activeMode={activeMode}
          discoveredData={discoveredData}
          directives={directives}
          setDirectives={setDirectives}
        />

        {/* Agent settings */}
        <div className="flex flex-col gap-2 rounded-sm border border-rh-line bg-rh-bg p-2.5">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="toggle-thinking"
              className="flex min-w-0 flex-1 cursor-pointer items-center gap-2"
              title="Let the agent reason through several passes before each step"
            >
              <BrainCircuit className={`h-3.5 w-3.5 shrink-0 ${thinking ? "text-rh-primary" : "text-rh-muted"}`} aria-hidden="true" />
              <span className={`${LABEL} truncate`}>Extended thinking</span>
              <span className="truncate text-micro text-rh-muted">
                · {thinking ? `${tierDisplayName} · ${(thinkingBudget / 1024).toFixed(0)}k` : "off"}
              </span>
            </label>
            <div className="flex shrink-0 items-center gap-2">
              <span className="relative inline-flex h-4 w-8 shrink-0 cursor-pointer items-center">
                <input
                  id="toggle-thinking"
                  type="checkbox"
                  role="switch"
                  checked={thinking}
                  onChange={(e) => setThinking(e.target.checked)}
                  className="peer sr-only"
                />
                <span
                  aria-hidden="true"
                  className="absolute inset-0 rounded-full bg-rh-line peer-checked:bg-rh-primary peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-rh-primary"
                />
                <span
                  aria-hidden="true"
                  className="absolute left-0.5 top-0.5 h-3 w-3 rounded-full bg-rh-text transition-transform peer-checked:translate-x-4 peer-checked:bg-rh-bg"
                />
              </span>
              <button
                type="button"
                onClick={() => setSettingsMinimized((v) => !v)}
                aria-expanded={!settingsMinimized}
                aria-label={settingsMinimized ? "Expand agent settings" : "Minimize agent settings"}
                title={settingsMinimized ? "Expand agent settings" : "Minimize agent settings"}
                className="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text"
              >
                {settingsMinimized ? (
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          {!settingsMinimized && (
            <>
              <div className="flex flex-col gap-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="shrink-0 text-micro font-medium text-rh-muted">Tier</span>
                  <div
                    role="radiogroup"
                    aria-label="Agent model tier"
                    className="inline-flex shrink-0 items-center gap-0.5 rounded-sm border border-rh-line bg-rh-surface p-0.5"
                  >
                    {TIERS.map((t) => {
                      const isSelected = modelTier === t.id;
                      return (
                        <label
                          key={t.id}
                          id={`tier-radio-${t.id}`}
                          title={`${t.label} (${t.tokens}): ${t.desc}`}
                          className={`relative inline-flex cursor-pointer items-center whitespace-nowrap rounded-[3px] px-1.5 py-0.5 text-micro font-medium transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-1 has-[:focus-visible]:outline-rh-primary ${
                            isSelected
                              ? "bg-rh-primary text-rh-on-primary"
                              : "text-rh-muted hover:text-rh-text"
                          }`}
                        >
                          <input
                            type="radio"
                            name="agent-model-tier"
                            value={t.id}
                            checked={isSelected}
                            onChange={() => {
                              setModelTier(t.id);
                              setThinkingBudget(t.tokensNum);
                            }}
                            className="sr-only"
                          />
                          <span>{t.label}</span>
                        </label>
                      );
                    })}
                  </div>

                  {thinking && (
                    <div className="flex min-w-[140px] flex-1 items-center gap-1.5">
                      <label htmlFor="composer-thinking-budget-slider" className="shrink-0 text-micro font-medium text-rh-muted">
                        Budget
                      </label>
                      <input
                        id="composer-thinking-budget-slider"
                        type="range"
                        min={1024}
                        max={32768}
                        step={1024}
                        value={thinkingBudget}
                        onChange={(e) => setThinkingBudget(Number(e.target.value))}
                        className="h-1 min-w-[48px] flex-1 cursor-pointer accent-rh-primary"
                      />
                      <span className="shrink-0 text-micro font-medium tabular-nums text-rh-primary">
                        {thinkingBudget.toLocaleString("en-US")} tok
                      </span>
                    </div>
                  )}
                </div>

                {(modelTier === "max" || modelTier === "max_pro") && (
                  <p role="note" className="text-micro text-rh-cond">
                    Slower runs: a {modelTier === "max_pro" ? "32k" : "16k"} reasoning budget makes the planner wait
                    for long answers. With small or flash models (for example qwen3.8-flash) use High for faster
                    runs; the planner is capped at High automatically when the model answers slowly.
                  </p>
                )}
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="flex min-w-0 flex-col gap-1">
                  <label htmlFor="composer-select-profile" className="text-micro font-medium text-rh-muted">
                    Profile
                  </label>
                  <select
                    id="composer-select-profile"
                    value={profile}
                    onChange={(e) => setProfile(e.target.value)}
                    className={`${FIELD} cursor-pointer py-1 text-xs`}
                  >
                    <option value="standard">Standard (multi-agent)</option>
                    <option value="quick">Quick (contract and smoke)</option>
                    <option value="deep">Deep (chaos and adversarial)</option>
                  </select>
                </div>

                <div className="flex min-w-0 flex-col gap-1">
                  <label htmlFor="composer-max-steps-preset" className="text-micro font-medium text-rh-muted">
                    Max steps
                  </label>
                  <div className="flex items-center gap-1">
                    <select
                      id="composer-max-steps-preset"
                      value={isCustomSteps ? "custom" : String(maxSteps)}
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val === "custom") {
                          setIsCustomSteps(true);
                        } else {
                          setIsCustomSteps(false);
                          const n = Number(val);
                          setMaxSteps(n);
                          setCustomInputValue(String(n));
                        }
                      }}
                      className={`${FIELD} min-w-0 cursor-pointer py-1 text-xs ${isCustomSteps ? "w-1/2" : "w-full"}`}
                    >
                      <option value="5">5 (quick)</option>
                      <option value="10">10 (standard)</option>
                      <option value="15">15 (balanced)</option>
                      <option value="25">25 (deep)</option>
                      <option value="50">50 (exhaustive)</option>
                      <option value="custom">Custom...</option>
                    </select>

                    {isCustomSteps && (
                      <input
                        id="composer-max-steps"
                        type="number"
                        min={1}
                        max={50}
                        value={customInputValue}
                        aria-label="Custom max steps (1 to 50)"
                        onChange={(e) => {
                          const text = e.target.value;
                          setCustomInputValue(text);
                          const parsed = parseInt(text, 10);
                          if (!isNaN(parsed) && parsed >= 1 && parsed <= 50) {
                            setMaxSteps(parsed);
                          }
                        }}
                        onBlur={() => {
                          const parsed = parseInt(customInputValue, 10);
                          if (isNaN(parsed) || parsed < 1) {
                            setMaxSteps(1);
                            setCustomInputValue("1");
                          } else if (parsed > 50) {
                            setMaxSteps(50);
                            setCustomInputValue("50");
                          } else {
                            setMaxSteps(parsed);
                            setCustomInputValue(String(parsed));
                          }
                        }}
                        placeholder="1-50"
                        className={`${FIELD} w-1/2 min-w-0 py-1 text-center text-xs tabular-nums`}
                      />
                    )}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Pinned bottom: launch */}
      <div className="flex shrink-0 flex-col gap-1.5 border-t border-rh-line p-2.5">
        <p className="truncate text-micro text-rh-muted">
          {tierDisplayName} tier · {maxSteps} steps · {profile} profile · thinking {thinking ? "on" : "off"}
        </p>
        <div className="flex flex-nowrap items-center gap-1.5">
          <button
            id="btn-launch-swarm"
            type="button"
            onClick={onLaunch}
            disabled={isRunning}
            aria-busy={isRunning}
            className="rh-tactile inline-flex h-9 min-w-0 flex-1 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-sm bg-rh-primary px-3 text-xs font-semibold text-rh-bg hover:bg-rh-primary-hover disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:bg-rh-primary"
          >
            {isRunning ? (
              <>
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
                Running agent...
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 shrink-0 fill-current" aria-hidden="true" />
                Run agent
              </>
            )}
          </button>

          {onQueueTask && (
            <button
              id="btn-queue-agent-task"
              type="button"
              onClick={() => void onQueueTask()}
              disabled={isQueueing}
              className="rh-tactile inline-flex h-9 shrink-0 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-sm border border-rh-line bg-rh-bg px-2.5 text-xs font-semibold text-rh-text hover:bg-rh-raised disabled:cursor-not-allowed disabled:opacity-60"
              title="Add this Agent QA run to the Agent Studio sequential queue"
            >
              {isQueueing ? (
                <Loader2 className="h-3 w-3 animate-spin text-rh-primary" aria-hidden="true" />
              ) : (
                <ListPlus className="h-3 w-3 text-rh-primary" aria-hidden="true" />
              )}
              <span>Queue</span>
            </button>
          )}

          {onOrchestrateAll && (
            <button
              id="btn-orchestrate-sections"
              type="button"
              onClick={() => void onOrchestrateAll()}
              disabled={isOrchestrating}
              className="rh-tactile inline-flex h-9 shrink-0 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-sm border border-rh-primary/40 bg-rh-primary/10 px-2.5 text-xs font-semibold text-rh-primary hover:bg-rh-primary/20 disabled:cursor-not-allowed disabled:opacity-60"
              title="Only Agents can execute simultaneously across all sections"
            >
              {isOrchestrating ? (
                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
              ) : (
                <Layers className="h-3 w-3" aria-hidden="true" />
              )}
              <span>Orchestrate All</span>
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
