import React from "react";
import { Terminal, Check, Copy } from "lucide-react";
import type { CurlTestResponse } from "@/types/network";
import { PANEL, BTN_SECONDARY } from "./types";
import { Eyebrow, KvRow, KvValue, Meter } from "./LabBits";

export interface CurlProbeCardProps {
  target: string;
  curlResult: CurlTestResponse | null;
  isCurlRunning: boolean;
  handleRunCurl: () => void;
  copyToClipboard: (text: string, id: string) => void;
  copiedText: string | null;
}

export function CurlProbeCard({
  target,
  curlResult,
  isCurlRunning,
  handleRunCurl,
  copyToClipboard,
  copiedText,
}: CurlProbeCardProps) {
  // Derived from the probe response only (no clock, no randomness).
  const startTransferMs = (curlResult?.starttransfer_s ?? 0) * 1000;
  const totalMs = (curlResult?.total_s ?? 0) * 1000;

  return (
    <div className={`${PANEL} space-y-3`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Eyebrow icon={<Terminal className="h-4 w-4" />} className="shrink-0">
          cURL diagnostic probe
        </Eyebrow>

        {curlResult && (
          <button
            type="button"
            onClick={() => copyToClipboard(curlResult.command, "curl-command")}
            className={BTN_SECONDARY}
          >
            {copiedText === "curl-command" ? (
              <>
                <Check className="w-3.5 h-3.5 text-rh-go" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy cURL</span>
              </>
            )}
          </button>
        )}
      </div>

      {curlResult ? (
        <div className="space-y-3 text-xs">
          {/* Generated cURL command */}
          <div className="p-3 bg-rh-bg rounded-[6px] border border-rh-line font-mono text-rh-text break-all select-all">
            {curlResult.command}
          </div>

          {/* Sub-millisecond timings: `.rh-kv` rows, so a long value never breaks the 390px card. */}
          <div>
            <KvRow k="DNS lookup">
              <KvValue>{(curlResult.dns_lookup_s * 1000).toFixed(1)}ms</KvValue>
            </KvRow>
            <KvRow k="TCP connect">
              <KvValue>{(curlResult.connect_s * 1000).toFixed(1)}ms</KvValue>
            </KvRow>
            <KvRow k="TLS / app connect">
              <KvValue>{(curlResult.appconnect_s * 1000).toFixed(1)}ms</KvValue>
            </KvRow>
            <KvRow k="TTFB">
              <KvValue>{(curlResult.starttransfer_s * 1000).toFixed(1)}ms</KvValue>
            </KvRow>
            <KvRow k="Total RTT">
              <KvValue>{(curlResult.total_s * 1000).toFixed(1)}ms</KvValue>
            </KvRow>
            <KvRow k="HTTP status">
              <KvValue>{curlResult.status_code}</KvValue>
            </KvRow>
            <KvRow k="cURL exit code">
              <KvValue>{curlResult.exit_code}</KvValue>
            </KvRow>
            <div className="pt-3">
              <Meter
                share={
                  curlResult.total_s > 0 ? curlResult.starttransfer_s / curlResult.total_s : 0
                }
                label={`TTFB ${startTransferMs}ms of ${totalMs}ms total`}
              />
            </div>
          </div>

          {/* Output text */}
          {curlResult.stdout && (
            <div className="p-3 bg-rh-bg rounded-[6px] border border-rh-line font-mono text-rh-text max-h-40 min-h-0 overflow-y-auto whitespace-pre-wrap">
              {curlResult.stdout}
            </div>
          )}
        </div>
      ) : (
        <div className="p-4 rounded-[6px] bg-rh-bg border border-rh-line text-rh-muted text-xs flex flex-wrap items-center justify-between gap-3">
          <span>
            No cURL probe has run yet. Run one to time DNS, TCP, TLS and TTFB against{" "}
            <span className="font-mono text-rh-text">{target}</span>.
          </span>
          <button
            type="button"
            onClick={handleRunCurl}
            disabled={isCurlRunning}
            className={BTN_SECONDARY}
          >
            {isCurlRunning ? "Running..." : "Run probe"}
          </button>
        </div>
      )}
    </div>
  );
}
