import React from "react";
import { Globe, RotateCw, Play, Compass, BrainCircuit } from "lucide-react";
import type { MultiRegionReport } from "@/types/network";
import { BTN_PRIMARY, KPI_CARD, PANEL, CHIP, sentence } from "./types";
import { Eyebrow, KvRow, KvValue, Meter, NotMeasured, StatusDot } from "./LabBits";

export interface MultiRegionViewProps {
  target: string;
  multiRegionReport: MultiRegionReport | null;
  isMultiRegionRunning: boolean;
  handleRunMultiRegion: () => void;
}

export function MultiRegionView({
  target,
  multiRegionReport,
  isMultiRegionRunning,
  handleRunMultiRegion,
}: MultiRegionViewProps) {
  return (
    <div className="space-y-6">
      {/* Target bar */}
      <div className="flex flex-col gap-2.5 rounded-[10px] border border-rh-line bg-rh-surface p-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
        <div className="flex min-w-0 items-center gap-2 text-xs">
          <Globe className="h-3.5 w-3.5 shrink-0 text-rh-muted" aria-hidden="true" />
          <span className="rh-eyebrow shrink-0">Target URL</span>
          <span className="min-w-0 truncate font-mono text-rh-text" title={target}>
            {target}
          </span>
        </div>
        <button
          id="btn-run-multi-region"
          type="button"
          onClick={handleRunMultiRegion}
          disabled={isMultiRegionRunning}
          className={BTN_PRIMARY}
        >
          {isMultiRegionRunning ? (
            <>
              <RotateCw className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              <span>Probing global mesh...</span>
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
              <span>Probe 4-region edge mesh</span>
            </>
          )}
        </button>
      </div>

      {/* Global edge overview — measured values, or `.rh-ne` until the 4-region probe runs */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 sm:gap-4 lg:grid-cols-4">
        <div className={KPI_CARD}>
          <Eyebrow>Global edge CDN</Eyebrow>
          {multiRegionReport ? (
            <div className="mt-2">
              <StatusDot
                tone={multiRegionReport.cdn_edge_active ? "go" : "cond"}
                word={multiRegionReport.cdn_edge_active ? "Active (edge POPs)" : "Direct origin"}
              />
            </div>
          ) : (
            <NotMeasured
              className="mt-2"
              anim={isMultiRegionRunning}
              caption={
                isMultiRegionRunning
                  ? "Measuring across the 4 regions"
                  : "Not probed yet — run the edge probe"
              }
            />
          )}
        </div>

        <div className={KPI_CARD}>
          <Eyebrow>Fastest node</Eyebrow>
          {multiRegionReport?.fastest_region ? (
            <KvValue className="text-xl mt-2">{multiRegionReport.fastest_region}</KvValue>
          ) : (
            <NotMeasured
              className="mt-2"
              anim={isMultiRegionRunning}
              caption={isMultiRegionRunning ? "Comparing 4 regions" : "Not probed yet"}
            />
          )}
        </div>

        <div className={KPI_CARD}>
          <Eyebrow>Slowest node</Eyebrow>
          {multiRegionReport?.slowest_region ? (
            <KvValue className="text-xl mt-2">{multiRegionReport.slowest_region}</KvValue>
          ) : (
            <NotMeasured
              className="mt-2"
              anim={isMultiRegionRunning}
              caption={isMultiRegionRunning ? "Comparing 4 regions" : "Not probed yet"}
            />
          )}
        </div>

        <div className={KPI_CARD}>
          <Eyebrow>Max regional disparity</Eyebrow>
          {multiRegionReport ? (
            <>
              <div className="mt-2 flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <KvValue
                  className="text-2xl"
                  tone={
                    multiRegionReport.regional_disparity_ms <= 100
                      ? "text-rh-go"
                      : multiRegionReport.regional_disparity_ms <= 200
                        ? "text-rh-cond"
                        : "text-rh-nogo"
                  }
                >
                  {multiRegionReport.regional_disparity_ms}ms
                </KvValue>
                <span className="min-w-0 text-xs text-rh-muted">cross-continental delta</span>
              </div>
              <Meter
                className="mt-3"
                share={multiRegionReport.regional_disparity_ms / 400}
                tone={
                  multiRegionReport.regional_disparity_ms <= 100
                    ? "go"
                    : multiRegionReport.regional_disparity_ms <= 200
                      ? "cond"
                      : "nogo"
                }
                label={`Regional disparity ${multiRegionReport.regional_disparity_ms}ms on a 400ms scale`}
              />
            </>
          ) : (
            <NotMeasured
              className="mt-2"
              anim={isMultiRegionRunning}
              caption={isMultiRegionRunning ? "Comparing 4 regions" : "Not probed yet"}
            />
          )}
        </div>
      </div>

      {/* Regional cards — one column at phone width so the kv rows keep their room */}
      {multiRegionReport ? (
        <div className={multiRegionReport.regions.length === 1 ? "grid grid-cols-1 gap-4 lg:grid-cols-2 items-stretch" : "space-y-4"}>
          <div className={multiRegionReport.regions.length === 1 ? "grid grid-cols-1" : "grid grid-cols-1 gap-3 md:grid-cols-2 md:gap-4"}>
          {multiRegionReport.regions.map((reg) => (
            <div key={reg.region_id} className={`${PANEL} space-y-3`}>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rh-line pb-2.5">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="text-xl shrink-0" aria-hidden="true">
                    {reg.flag}
                  </span>
                  <div className="min-w-0">
                    <h4 className="truncate text-sm font-semibold text-rh-text">{reg.region_name}</h4>
                    <span className="block min-w-0 truncate text-xs text-rh-muted">{reg.location}</span>
                  </div>
                </div>
                <span
                  className={`${CHIP} shrink-0 ${
                    reg.status === "OPTIMAL"
                      ? "bg-rh-go/15 text-rh-go"
                      : reg.status === "ELEVATED"
                      ? "bg-rh-cond/15 text-rh-cond"
                      : "bg-rh-nogo/15 text-rh-nogo"
                  }`}
                >
                  <span
                    className={`rh-dot rh-dot--${
                      reg.status === "OPTIMAL" ? "go" : reg.status === "ELEVATED" ? "cond" : "nogo"
                    }`}
                    aria-hidden="true"
                  />
                  {sentence(reg.status)}
                </span>
              </div>

              {/* Timing metrics: one .rh-kv row per phase; the 4 columns never collapse into a 390px squeeze. */}
              <div>
                <KvRow k="DNS">
                  <KvValue>{reg.dns_time_ms}ms</KvValue>
                </KvRow>
                <KvRow k="TCP SYN">
                  <KvValue>{reg.tcp_connect_ms}ms</KvValue>
                </KvRow>
                <KvRow k="TTFB">
                  <KvValue>{reg.ttfb_ms}ms</KvValue>
                </KvRow>
                <KvRow k="Total RTT">
                  <KvValue>{reg.total_time_ms}ms</KvValue>
                </KvRow>
                <KvRow k="Jitter">
                  <KvValue>{reg.jitter_ms}ms</KvValue>
                </KvRow>
                <KvRow k="Packet loss">
                  <KvValue>{reg.packet_loss_pct}%</KvValue>
                </KvRow>
                <div className="space-y-2 pt-3">
                  <Meter
                    share={
                      reg.total_time_ms > 0 ? reg.ttfb_ms / reg.total_time_ms : 0
                    }
                    label={`TTFB ${reg.ttfb_ms}ms of ${reg.total_time_ms}ms round trip`}
                  />
                  <Meter
                    share={reg.packet_loss_pct / 100}
                    tone={
                      reg.status === "OPTIMAL" ? "go" : reg.status === "ELEVATED" ? "cond" : "nogo"
                    }
                    label={`Packet loss ${reg.packet_loss_pct}% (node status ${sentence(reg.status)})`}
                  />
                </div>
              </div>

              <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs text-rh-muted pt-1">
                <span className="rh-eyebrow shrink-0">Edge POP</span>
                <span className="min-w-0 overflow-wrap-anywhere font-mono text-rh-text">
                  {reg.edge_pop}
                </span>
              </div>

              <p className="text-xs text-rh-muted leading-relaxed border-t border-rh-line pt-2">
                {reg.notes}
              </p>
            </div>
          ))}
          </div>
          {/* Agent verdict — placed beside the single region card when only 1 host was measured */}
          <div className="space-y-3 rounded-[10px] border border-rh-line bg-rh-surface p-4 lg:p-5">
            <Eyebrow icon={<BrainCircuit className="h-4 w-4" />}>
              Agent verdict and routing insights
            </Eyebrow>
            <p className="rounded-[6px] border border-rh-line bg-rh-bg p-3 text-xs leading-relaxed text-rh-text overflow-wrap-anywhere">
              {multiRegionReport.agent_verdict}
            </p>
            {multiRegionReport.recommendations.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <Eyebrow>Recommended optimizations</Eyebrow>
                <ol className="list-decimal space-y-1.5 pl-5 text-xs text-rh-text">
                  {multiRegionReport.recommendations.map((rec, idx) => (
                    <li key={idx} className="min-w-0 leading-relaxed overflow-wrap-anywhere">
                      {rec}
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="space-y-3 rounded-[10px] border border-dashed border-rh-line bg-rh-surface p-6 text-center lg:p-8">
          <Compass className="mx-auto h-8 w-8 text-rh-muted" aria-hidden="true" />
          <h4 className="text-sm font-semibold text-rh-text">No edge mesh results yet</h4>
          <p className="mx-auto max-w-lg text-xs leading-relaxed text-rh-muted">
            This probes the target URL from 4 geographic regions (US-East, EU-West, APAC-Mumbai,
            APAC-Singapore) to catch geo-DNS propagation issues and CDN edge cache misses.
          </p>
          <button
            type="button"
            onClick={handleRunMultiRegion}
            disabled={isMultiRegionRunning}
            className={`${BTN_PRIMARY} w-full sm:w-auto`}
          >
            {isMultiRegionRunning ? "Probing global nodes..." : "Run 4-region edge probe"}
          </button>
        </div>
      )}
    </div>
  );
}
