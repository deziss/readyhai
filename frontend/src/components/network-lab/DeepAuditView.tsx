import React from "react";
import {
  Globe,
  RotateCw,
  ShieldCheck,
  ShieldAlert,
  ChevronDown,
  ChevronUp,
  Network,
  FileCode,
  Layers,
  Lock,
  Unlock,
  Flame,
} from "lucide-react";
import type { DeepAuditReport } from "@/types/network";
import type { DeepAuditEntry } from "@/lib/deepAuditCache";
import {
  BTN_PRIMARY,
  CHIP,
  FOCUS,
  INPUT_CLS,
  PANEL,
  PILLAR_TITLE,
  sentence,
} from "./types";
import {
  Eyebrow,
  KvRow,
  KvValue,
  Meter,
  NotMeasured,
  RowMessage,
} from "./LabBits";

interface DeepAuditViewProps {
  target: string;
  setTarget: (target: string) => void;
  isDeepAuditRunning: boolean;
  deepAuditError: string | null;
  deepAuditReport: DeepAuditReport | null;
  deepAuditEntry: DeepAuditEntry | null;
  showRemediation: boolean;
  setShowRemediation: (show: boolean) => void;
  onRunDeepAudit: () => void;
}

export function DeepAuditView({
  target,
  setTarget,
  isDeepAuditRunning,
  deepAuditError,
  deepAuditReport,
  deepAuditEntry,
  showRemediation,
  setShowRemediation,
  onRunDeepAudit,
}: DeepAuditViewProps) {
  return (
    <div className="space-y-6">
      {/* Target and action bar */}
      <div className="flex flex-col gap-2.5 rounded-[10px] border border-rh-line bg-rh-surface p-2.5 sm:flex-row sm:items-center sm:gap-3">
        <div className="relative min-w-0 flex-1">
          <Globe className="absolute left-3 top-2.5 h-4 w-4 text-rh-muted" aria-hidden="true" />
          <input
            id="input-deep-audit-target"
            type="text"
            aria-label="Target URL"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://app.example.com"
            className={`w-full pl-9 pr-3 py-2 font-mono ${INPUT_CLS}`}
          />
        </div>

        <button
          id="btn-run-deep-audit"
          type="button"
          onClick={onRunDeepAudit}
          disabled={isDeepAuditRunning}
          className={`${BTN_PRIMARY} shrink-0`}
        >
          {isDeepAuditRunning ? (
            <>
              <RotateCw className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              <span>Auditing 6 pillars...</span>
            </>
          ) : (
            <>
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Run complete deep audit</span>
            </>
          )}
        </button>
      </div>

      {/* Health banner, live progress, or launch prompt */}
      {isDeepAuditRunning ? (
        <div role="status" className="space-y-4 rounded-[10px] border border-rh-line bg-rh-surface p-5 text-center lg:p-7">
          <RotateCw className="mx-auto h-7 w-7 animate-spin text-rh-info" aria-hidden="true" />
          <div className="space-y-1">
            <h3 className="flex flex-wrap items-center justify-center gap-2 text-base font-semibold text-rh-text">
              <span>Probing all 6 network and protocol pillars</span>
              <span className="min-w-0 max-w-full rounded-[6px] bg-rh-raised px-2 py-0.5 font-mono text-xs font-normal text-rh-text overflow-wrap-anywhere">
                {target}
              </span>
            </h3>
            <p className="mx-auto max-w-lg text-xs leading-relaxed text-rh-muted">
              Running parallel protocol sweeps: IPv4/IPv6 Happy Eyeballs, sub-resource cascade, HTTP/2 ALPN, TLS 1.3 chain, CORS preflight and path MTU black holes. This usually takes 4 to 8 seconds.
            </p>
          </div>

          {/* In-flight sweep: progress percentage is not reported, so the bar animates without a number. */}
          <Meter anim label="6-pillar audit sweep progress" />

          <div className="mx-auto grid max-w-xl grid-cols-1 gap-2 pt-2 text-left text-xs sm:grid-cols-2 lg:grid-cols-3">
            {[
              "IPv4 / IPv6 Happy Eyeballs",
              "Sub-resource cascade",
              "HTTP/2 and HTTP/3 matrix",
              "TLS 1.3 chain check",
              "CORS preflight check",
              "MTU size sweep",
            ].map((label, i) => (
              <div key={label} className="flex min-w-0 items-center gap-2 rounded-[6px] border border-rh-line bg-rh-bg p-2 text-rh-text">
                <span className="rh-dot rh-dot--running shrink-0" aria-hidden="true" />
                <span className="min-w-0 truncate">{i + 1}. {label}</span>
              </div>
            ))}
          </div>
        </div>
      ) : deepAuditError ? (
        <div className="space-y-3 rounded-[10px] border border-l-4 border-rh-line border-l-rh-nogo bg-rh-surface p-5 lg:p-6">
          <div className="flex min-w-0 items-center gap-2">
            <ShieldAlert className="h-5 w-5 shrink-0 text-rh-nogo" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-rh-text">The deep audit did not complete</h3>
          </div>
          <RowMessage>{deepAuditError}</RowMessage>
          <p className="text-xs leading-relaxed text-rh-muted">
            Check that the target URL is reachable from the ReadyHai backend, then retry.
          </p>
          <button
            type="button"
            onClick={onRunDeepAudit}
            className={BTN_PRIMARY}
          >
            Retry audit
          </button>
        </div>
      ) : deepAuditReport ? (
        <div className={`p-5 rounded-[10px] bg-rh-surface border border-rh-line border-l-4 space-y-4 ${
          deepAuditReport.overall_verdict === "PASS"
            ? "border-l-rh-go"
            : deepAuditReport.overall_verdict === "WARN"
            ? "border-l-rh-cond"
            : deepAuditReport.overall_verdict === "FAIL"
            ? "border-l-rh-nogo"
            : "border-l-rh-line"
        }`}>
          {/* Verdict, evaluated target and health score */}
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5 min-w-0 flex-1">
              <div className="flex items-center gap-2.5 flex-wrap">
                <span className={`px-2.5 py-0.5 rounded-[6px] text-xs font-semibold ${
                  deepAuditReport.overall_verdict === "PASS" ? "bg-rh-go/15 text-rh-go" :
                  deepAuditReport.overall_verdict === "WARN" ? "bg-rh-cond/15 text-rh-cond" :
                  deepAuditReport.overall_verdict === "FAIL" ? "bg-rh-nogo/15 text-rh-nogo" :
                  "bg-rh-raised text-rh-muted"
                }`}>
                  Verdict: {sentence(deepAuditReport.overall_verdict) || "not evaluated"}
                </span>
                <span className="min-w-0 max-w-full text-xs text-rh-muted">
                  Evaluated <span className="font-mono overflow-wrap-anywhere">{deepAuditReport.target}</span>
                  {deepAuditEntry && ` · audited ${new Date(deepAuditEntry.ts).toLocaleString()}`}
                </span>
              </div>
              <p className="text-sm font-semibold text-rh-text leading-relaxed">
                {deepAuditReport.executive_summary}
              </p>
            </div>

            <div className="flex w-full shrink-0 flex-col justify-center rounded-[10px] border border-rh-line bg-rh-bg p-3 sm:w-auto sm:items-center lg:min-w-[9rem]">
              <Eyebrow>Health score</Eyebrow>
              <span className="mt-1 flex items-baseline gap-1">
                <KvValue
                  className="text-3xl"
                  tone={
                    deepAuditReport.health_score >= 90
                      ? "text-rh-go"
                      : deepAuditReport.health_score >= 70
                        ? "text-rh-cond"
                        : "text-rh-nogo"
                  }
                >
                  {deepAuditReport.health_score}
                </KvValue>
                <span className="text-sm text-rh-muted">/100</span>
              </span>
              <Meter
                className="mt-2"
                share={deepAuditReport.health_score / 100}
                tone={
                  deepAuditReport.health_score >= 90
                    ? "go"
                    : deepAuditReport.health_score >= 70
                      ? "cond"
                      : "nogo"
                }
                label={`Health score ${deepAuditReport.health_score} of 100`}
              />
            </div>
          </div>

          {/* Identified risks */}
          {deepAuditReport.identified_risks.length > 0 && (
            <div className="pt-3 border-t border-rh-line space-y-2">
              <Eyebrow icon={<ShieldAlert className="h-3.5 w-3.5" />}>
                Identified flakiness and network risks ({deepAuditReport.identified_risks.length})
              </Eyebrow>
              <ul className="flex flex-wrap gap-2">
                {deepAuditReport.identified_risks.map((risk, idx) => (
                  <li
                    key={idx}
                    className="flex min-w-0 max-w-full items-start gap-1.5 rounded-[6px] bg-rh-nogo/15 px-3 py-1.5 text-xs text-rh-nogo"
                  >
                    <span className="rh-dot rh-dot--nogo mt-1 shrink-0" aria-hidden="true" />
                    <span className="min-w-0 overflow-wrap-anywhere">{risk}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Expandable remediation */}
          {deepAuditReport.remediation_checklist.length > 0 && (
            <div className="pt-3 border-t border-rh-line">
              <button
                type="button"
                onClick={() => setShowRemediation(!showRemediation)}
                aria-expanded={showRemediation}
                className={`inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-[6px] pr-2 text-xs font-medium text-rh-text transition-colors hover:text-rh-primary sm:min-h-0 ${FOCUS}`}
              >
                {showRemediation ? <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" /> : <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />}
                <span>{showRemediation ? "Hide" : "Show"} remediation steps ({deepAuditReport.remediation_checklist.length} actions)</span>
              </button>

              {showRemediation && (
                <ol className="mt-2.5 space-y-1.5 pl-8 list-decimal text-xs text-rh-text bg-rh-bg p-3 rounded-[6px] border border-rh-line">
                  {deepAuditReport.remediation_checklist.map((rem, idx) => (
                    <li key={idx} className="leading-relaxed">{rem}</li>
                  ))}
                </ol>
              )}
            </div>
          )}
        </div>
      ) : (
        <div className="p-8 rounded-[10px] bg-rh-surface border border-dashed border-rh-line text-center space-y-3">
          <Network className="w-10 h-10 text-rh-muted mx-auto" aria-hidden="true" />
          <h3 className="text-base font-semibold text-rh-text">No deep audit yet for this target</h3>
          <p className="text-xs text-rh-muted max-w-md mx-auto">
            The audit checks IPv4 vs IPv6 Happy Eyeballs, the sub-resource cascade (MIME and SPA fallbacks), HTTP/1.1 vs HTTP/2 vs HTTP/3, the TLS certificate chain, CORS preflight and MTU black holes.
          </p>
          <button
            type="button"
            onClick={onRunDeepAudit}
            disabled={isDeepAuditRunning}
            className={BTN_PRIMARY}
          >
            Run 6-pillar audit
          </button>
        </div>
      )}

      {/* The 6 pillars */}
      {deepAuditReport && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {/* Pillar 1: dual-stack IPv4 vs IPv6 */}
          <div className={`${PANEL} space-y-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={PILLAR_TITLE}>
                <Globe className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                <span>1. Dual-stack and Happy Eyeballs</span>
              </span>
              <span className={`${CHIP} ${
                deepAuditReport.dual_stack.happy_eyeballs_risk ? "bg-rh-nogo/15 text-rh-nogo" :
                deepAuditReport.dual_stack.has_ipv4 ? "bg-rh-go/15 text-rh-go" : "bg-rh-raised text-rh-muted"
              }`}>
                {deepAuditReport.dual_stack.ipv6_status}
              </span>
            </div>

            <div className="text-xs text-rh-text">
              <KvRow k="IPv4 address">
                {deepAuditReport.dual_stack.ipv4_addresses[0] ? (
                  <KvValue title={deepAuditReport.dual_stack.ipv4_addresses.join(", ")}>
                    <span className="font-sans">{deepAuditReport.dual_stack.ipv4_addresses[0]}</span>
                  </KvValue>
                ) : (
                  <NotMeasured caption="No A record returned" />
                )}
              </KvRow>
              <KvRow k="IPv4 latency">
                {deepAuditReport.dual_stack.ipv4_latency_ms != null ? (
                  <KvValue>{deepAuditReport.dual_stack.ipv4_latency_ms}ms</KvValue>
                ) : (
                  <NotMeasured caption="IPv4 latency not measured" />
                )}
              </KvRow>
              <KvRow k="IPv6 AAAA record">
                {deepAuditReport.dual_stack.has_ipv6 ? (
                  <KvValue title={deepAuditReport.dual_stack.ipv6_addresses.join(", ")}>
                    <span className="font-sans">{deepAuditReport.dual_stack.ipv6_addresses[0]}</span>
                  </KvValue>
                ) : (
                  <NotMeasured caption="No AAAA record published" />
                )}
              </KvRow>
              {deepAuditReport.dual_stack.ipv6_latency_ms != null ? (
                <KvRow k="IPv6 latency">
                  <KvValue>{deepAuditReport.dual_stack.ipv6_latency_ms}ms</KvValue>
                </KvRow>
              ) : null}
            </div>
            <p className="text-xs text-rh-muted leading-relaxed pt-2 border-t border-rh-line">
              {deepAuditReport.dual_stack.diagnosis}
            </p>
          </div>

          {/* Pillar 2: sub-resource cascade and SPA mismatch */}
          <div className={`${PANEL} space-y-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={PILLAR_TITLE}>
                <FileCode className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                <span>2. Sub-resource cascade (SPA and assets)</span>
              </span>
              <span className={`${CHIP} tabular-nums ${
                deepAuditReport.subresources.spa_fallback_mismatches > 0 ? "bg-rh-nogo/15 text-rh-nogo" :
                deepAuditReport.subresources.broken_count > 0 ? "bg-rh-cond/15 text-rh-cond" :
                "bg-rh-go/15 text-rh-go"
              }`}>
                {deepAuditReport.subresources.successful_count}/{deepAuditReport.subresources.total_discovered} OK
              </span>
            </div>

            <div className="text-xs text-rh-text">
              <KvRow k="Total assets probed">
                <KvValue>
                  {deepAuditReport.subresources.total_discovered} files (
                  {deepAuditReport.subresources.total_size_kb.toFixed(1)} KB)
                </KvValue>
              </KvRow>
              <KvRow k="Broken assets (4xx/5xx)">
                <KvValue
                  tone={
                    deepAuditReport.subresources.broken_count > 0
                      ? "font-semibold text-rh-nogo"
                      : undefined
                  }
                >
                  {deepAuditReport.subresources.broken_count}
                </KvValue>
              </KvRow>
              <KvRow k="SPA fallback mismatch (JS served as HTML)">
                <KvValue
                  tone={
                    deepAuditReport.subresources.spa_fallback_mismatches > 0
                      ? "font-semibold text-rh-nogo"
                      : undefined
                  }
                >
                  {deepAuditReport.subresources.spa_fallback_mismatches}
                </KvValue>
              </KvRow>
              <div className="pt-2">
                <Meter
                  share={
                    deepAuditReport.subresources.total_discovered > 0
                      ? deepAuditReport.subresources.successful_count /
                        deepAuditReport.subresources.total_discovered
                      : 0
                  }
                  tone={
                    deepAuditReport.subresources.spa_fallback_mismatches > 0
                      ? "nogo"
                      : deepAuditReport.subresources.broken_count > 0
                        ? "cond"
                        : "go"
                  }
                  label={`Assets served correctly ${deepAuditReport.subresources.successful_count} of ${deepAuditReport.subresources.total_discovered}`}
                />
              </div>
            </div>
            <p className="text-xs text-rh-muted leading-relaxed pt-2 border-t border-rh-line">
              {deepAuditReport.subresources.diagnosis}
            </p>
          </div>

          {/* Pillar 3: HTTP protocol matrix */}
          <div className={`${PANEL} space-y-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={PILLAR_TITLE}>
                <Layers className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                <span>3. HTTP protocol matrix</span>
              </span>
              <span className={`${CHIP} bg-rh-raised text-rh-text`}>
                {deepAuditReport.protocol_matrix.active_protocol}
              </span>
            </div>

            <div className="text-xs">
              {deepAuditReport.protocol_matrix.protocols.map((p, idx) => (
                <KvRow key={idx} k={p.protocol}>
                  {p.supported ? (
                    <KvValue tone="text-rh-go" title={`Negotiated in ${p.negotiation_time_ms}ms`}>
                      <span className="font-sans">Supported</span> ({p.negotiation_time_ms}ms)
                    </KvValue>
                  ) : (
                    <NotMeasured caption="Unavailable on this endpoint" />
                  )}
                </KvRow>
              ))}
            </div>
            <p className="text-xs text-rh-muted leading-relaxed pt-2 border-t border-rh-line">
              {deepAuditReport.protocol_matrix.diagnosis}
            </p>
          </div>

          {/* Pillar 4: TLS and certificate chain */}
          <div className={`${PANEL} space-y-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={PILLAR_TITLE}>
                {deepAuditReport.tls_chain.is_https ? (
                  <Lock className="w-4 h-4 text-rh-go" aria-hidden="true" />
                ) : (
                  <Unlock className="w-4 h-4 text-rh-cond" aria-hidden="true" />
                )}
                <span>4. TLS and certificate chain</span>
              </span>
              <span className={`${CHIP} bg-rh-raised text-rh-text`}>
                {deepAuditReport.tls_chain.tls_version}
              </span>
            </div>

            <div className="text-xs text-rh-text">
              <KvRow k="Cipher suite" hint={deepAuditReport.tls_chain.cipher}>
                <KvValue title={deepAuditReport.tls_chain.cipher}>
                  <span className="font-sans">{deepAuditReport.tls_chain.cipher}</span>
                </KvValue>
              </KvRow>
              <KvRow k="Issuer">
                <KvValue>
                  <span className="font-sans">{deepAuditReport.tls_chain.cert_issuer}</span>
                </KvValue>
              </KvRow>
              <KvRow k="Intermediate chain">
                <KvValue tone={deepAuditReport.tls_chain.is_intermediate_missing ? "font-semibold text-rh-nogo" : undefined}>
                  <span className="font-sans">
                    {deepAuditReport.tls_chain.is_intermediate_missing ? "Incomplete bundle" : "Complete"}
                  </span>
                </KvValue>
              </KvRow>
              {deepAuditReport.tls_chain.not_after ? (
                <KvRow k="Certificate expires">
                  <KvValue>
                    <span className="font-sans">{deepAuditReport.tls_chain.not_after}</span>
                  </KvValue>
                </KvRow>
              ) : (
                <KvRow k="Certificate expires">
                  <NotMeasured caption="Expiry not reported by this probe" />
                </KvRow>
              )}
              {deepAuditReport.tls_chain.days_remaining != null ? (
                <KvRow k="Days remaining">
                  <KvValue>{deepAuditReport.tls_chain.days_remaining}</KvValue>
                </KvRow>
              ) : (
                <KvRow k="Days remaining">
                  <NotMeasured caption="Not computed — no expiry date returned" />
                </KvRow>
              )}
              <KvRow k="OCSP stapling">
                {deepAuditReport.tls_chain.ocsp_stapled == null ? (
                  <NotMeasured caption="Not reported for this chain" />
                ) : (
                  <KvValue>
                    <span className="font-sans">
                      {deepAuditReport.tls_chain.ocsp_stapled ? "Stapled" : "Not stapled"}
                    </span>
                  </KvValue>
                )}
              </KvRow>
            </div>
            <p className="text-xs text-rh-muted leading-relaxed pt-2 border-t border-rh-line">
              {deepAuditReport.tls_chain.diagnosis}
            </p>
          </div>

          {/* Pillar 5: CORS preflight */}
          <div className={`${PANEL} space-y-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={PILLAR_TITLE}>
                <ShieldAlert className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                <span>5. CORS preflight boundary (OPTIONS)</span>
              </span>
              <span className={`${CHIP} tabular-nums ${
                deepAuditReport.cors_preflight.preflight_passed ? "bg-rh-go/15 text-rh-go" : "bg-rh-nogo/15 text-rh-nogo"
              }`}>
                HTTP {deepAuditReport.cors_preflight.preflight_status_code}
              </span>
            </div>

            <div className="text-xs text-rh-text">
              <KvRow k="Allow-Origin">
                {deepAuditReport.cors_preflight.allow_origin ? (
                  <KvValue>
                    <span className="font-sans">{deepAuditReport.cors_preflight.allow_origin}</span>
                  </KvValue>
                ) : (
                  <NotMeasured caption="Header absent from the preflight response" />
                )}
              </KvRow>
              <KvRow k="Allow-Methods">
                {deepAuditReport.cors_preflight.allow_methods ? (
                  <KvValue>
                    <span className="font-sans">{deepAuditReport.cors_preflight.allow_methods}</span>
                  </KvValue>
                ) : (
                  <NotMeasured caption="Header absent from the preflight response" />
                )}
              </KvRow>
              <KvRow k="Allow-Headers">
                {deepAuditReport.cors_preflight.allow_headers ? (
                  <KvValue>
                    <span className="font-sans">{deepAuditReport.cors_preflight.allow_headers}</span>
                  </KvValue>
                ) : (
                  <NotMeasured caption="Header absent from the preflight response" />
                )}
              </KvRow>
              <KvRow k="Allow-Credentials">
                {deepAuditReport.cors_preflight.allow_credentials ? (
                  <KvValue>
                    <span className="font-sans">{deepAuditReport.cors_preflight.allow_credentials}</span>
                  </KvValue>
                ) : (
                  <NotMeasured caption="Header absent from the preflight response" />
                )}
              </KvRow>
              <KvRow k="Preflight accepted">
                <KvValue
                  tone={
                    deepAuditReport.cors_preflight.preflight_passed
                      ? "font-semibold text-rh-go"
                      : "font-semibold text-rh-nogo"
                  }
                >
                  <span className="font-sans">
                    {deepAuditReport.cors_preflight.preflight_passed ? "Yes (200/204)" : "No (blocked)"}
                  </span>
                </KvValue>
              </KvRow>
            </div>
            <p className="text-xs text-rh-muted leading-relaxed pt-2 border-t border-rh-line">
              {deepAuditReport.cors_preflight.diagnosis}
            </p>
          </div>

          {/* Pillar 6: MTU and packet size sweep */}
          <div className={`${PANEL} space-y-3`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className={PILLAR_TITLE}>
                <Flame className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                <span>6. MTU and packet black hole sweep</span>
              </span>
              <span className={`${CHIP} tabular-nums ${
                deepAuditReport.mtu_sweep.black_hole_detected ? "bg-rh-nogo/15 text-rh-nogo" : "bg-rh-go/15 text-rh-go"
              }`}>
                Max safe: {deepAuditReport.mtu_sweep.maximum_safe_bytes}B
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 text-center text-xs sm:grid-cols-4">
              {deepAuditReport.mtu_sweep.sweep_results.map((m, idx) => (
                <div key={idx} className={`min-w-0 space-y-1 rounded-[6px] p-2 tabular-nums ${
                  m.success ? "bg-rh-go/15 text-rh-go" : "bg-rh-nogo/15 text-rh-nogo"
                }`}>
                  <div className="flex min-w-0 items-center justify-center gap-1.5 text-xs font-semibold">
                    <span className={`rh-dot rh-dot--${m.success ? "go" : "nogo"}`} aria-hidden="true" />
                    <span className="min-w-0 truncate">{m.payload_bytes}B</span>
                  </div>
                  <div className="truncate text-xs text-rh-muted">{m.duration_ms}ms</div>
                </div>
              ))}
            </div>
            <p className="text-xs text-rh-muted leading-relaxed pt-2 border-t border-rh-line">
              {deepAuditReport.mtu_sweep.diagnosis}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
