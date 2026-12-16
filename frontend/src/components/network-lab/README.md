# Network Lab Modular Architecture

## Responsibility
The `network-lab` module encapsulates all networking diagnostics, latency benchmarking, and protocol analysis tools for ReadyHai. It enables AI coding agents and developers to inspect, modify, and test network UI views in isolation.

## Component Slices
| File | Lines | Responsibility |
|---|---|---|
| `types.ts` | 43 | Shared design tokens, button styles, focus rings, and sentence-case formatters |
| `harExport.ts` | 76 | Standard HTTP Archive (HAR 1.2) serialization and client-side browser download |
| `LabHeader.tsx` | 169 | Tab navigation bar, active target display, requester egress IP chip, and HAR export trigger |
| `RegressConfigPanel.tsx` | 326 | Regressive testing sidebar (methods, iterations, throttling, headers, timeouts) |
| `RegressResultsView.tsx` | 449 | Availability KPIs, automated root-cause diagnosis, latency waterfall bar chart, and iteration rows |
| `DeepAuditView.tsx` | 605 | 6-pillar protocol audit view (IPv4/v6 Happy Eyeballs, Subresources, Protocol Matrix, TLS chain, CORS, MTU) |
| `MultiRegionView.tsx` | 272 | Distributed 4-region edge mesh probe, regional disparity metrics, and edge POP routing insights |
| `PrGateView.tsx` | 340 | PR status gate, embeddable SVG badges, PR comment generator, and GitHub Action workflow snippet |
| `CurlProbeCard.tsx` | 121 | Real-time cURL diagnostic probe, stage timing rows (DNS, TCP, TLS, TTFB), and stdout drawer |
| `LabBits.tsx` | 166 | Shared comp-02 pattern atoms (`.rh-kv` rows, `.rh-ne` not-evaluated cells, `.rh-bar` meters, status dots, `.rh-rowmsg`) used by every slice |
| `index.ts` | 10 | Barrel export for consumer components |
| `../NetworkLabView.tsx` | 705 | Top-level coordinator managing lab state, API lifecycle, and subtab switching |

## Public Interfaces
- `<NetworkLabView initialTarget="..." onRunningChange={...} ledgerScore={...} />`
- All sub-views exported via `./network-lab/index.ts`

## Invariants & Rules
1. **Isolated Views**: Each tab (Regress, Deep Audit, Multi-Region, PR Gate) is rendered in its own dedicated slice.
2. **Measurement Integrity**: Badges, HAR export, and PR comments only activate on measured backend data—never stubbed or fabricated values.
3. **UI Selector Stability**: Critical button IDs (`#btn-run-regress`, `#btn-run-deep-audit`, `#btn-run-multi-region`, `#btn-export-har`) must be preserved for automated testing.
4. **Pattern Layer (REVAMP PHASE 5)**: Detail rows use `.rh-kv` via `LabBits` (`KvRow`/`KvValue`), an unmeasured value is always `NotMeasured` (`.rh-ne`) and never `--`/`0`, meters use `Meter` (`.rh-bar`) with a share computed from backend-returned numbers only, and failures use `RowMessage` (`.rh-rowmsg`). Layout is mobile-first: 1 column at 390px, `sm:`/`lg:` for the grids, `--rh-pad-panel` padding, and `min-h-11` (or `min-h-11 min-w-11` for icon-only) tap targets.

## Verification
- Unit & Component tests:
  ```bash
  cd frontend && npm test -- --run
  ```
- Typecheck & Production Build:
  ```bash
  cd frontend && npx tsc --noEmit && npm run build
  ```
