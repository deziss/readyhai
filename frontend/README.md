# ReadyHai Studio (`v3.13.0`)

The Graphite Refined Studio web UI for ReadyHai's autonomous QA agent, UI & UX studio, static scans, vulnerability triage, fleet tracking, and network lab. Built with **Next.js 16**, **React 19**, **Tailwind CSS v4**, and **Lucide icons** on **Node 24**. It is a separate app from the Rust backend (`../src`): it talks to the backend's REST API through its own `/api/*` proxy.

> Next.js 16 has breaking changes from the versions most tools know. `AGENTS.md` points at the docs shipped in `node_modules/next/dist/docs/`; read the relevant guide there before changing routing, fonts or config.

## Navigation & Views (`NavRail.tsx`)

The collapsible left navigation rail (`NavRail.tsx`) organizes **11 views** into three sections plus documentation, paired with a global `Ctrl+K` Command Palette, a `Target` pill (default `https://example.com`), live model status, and a shared `ViewSubbar` across views:

- **WORK**
  - **Dashboard** (`/`): Full-width bento grid, latest-only view with `View more` toggles, compact 4-column Evidence integrity summary, and 5-column live Queues panel.
  - **Agent Studio** (`/agent`): Compacted Command Center (inline `your ip` + copy, 3 quick targets starting with `https://example.com`, collapsible Extended thinking, Tier mini-switch + Budget slider), 6-station StateGraph (`Recon`, `Discovery`, `Plan`, `Execute`, `Verify`, `Gate`), 5-7 side-by-side `Run budgets` + `Agent All-Sections Control Center`, `SectionTaskQueuePanel`, and `SideCanvas`.
  - **UI & UX** (`/ui-ux`): Playwright (`Chromium`, `Firefox`, `WebKit` border-highlighted chips), Lighthouse, `qwen3-vl-8b` / `qwen3-vl-8b-fp8` visual scoring, interactive feature testing, and In-App Reasoning Browser Agent (`host_cdp` / Playwright).
- **EVIDENCE**
  - **Agent History** (`/history`): Unified single summary card (`rh-glass rh-specular`), compact inline requester IP pill, scenario status filter counts, lifecycle chips, cancel flow (`POST /api/agent/runs/{id}/cancel`, 202), report downloads, delete, and "load into studio".
  - **Scans** (`/scans`): Unified single summary card (`rh-glass rh-specular`), Discovered routes summary (`N routes discovered`, `M APIs identified`), verdict/kind/severity filters, check grid, inline report buttons, and verdict reasons.
  - **Vulns** (`/vulns`): Client-side pagination (`10 / 25 / 50 / 100` rows/page), sticky right Actions & Detail/Trends columns, and table-header select-all + bulk actions (`Verify selected`, `Accept selected`, `Forget selected`, `Clear`) activated when multiple findings are selected.
- **PLATFORM**
  - **Network Lab** (`/network`): Flush underline tab rail (`Regressive lab`, `6-pillar protocol audit`, `Multi-region mesh`, `PR status gate`), and 6-6 side-by-side layouts for single-host Multi-region + Verdict, PR comment + GitHub Actions snippet, and cURL diagnostic probe + Queue/History panel. Audits are cached per target with a timestamp (PR comments are built from audits under 30 minutes old).
  - **Toolbox** (`/toolbox`): Tooling, diagnostics, and sandbox utility controls.
  - **Fleet** (`/fleet`): Client-side pagination (`10 / 25 / 50 / 100` rows/page; defaults to `10`) with sticky right Actions & Detail/Trends columns.
  - **Settings** (`/settings`): Full-width 2-column layout (`This browser` + `Access control (RBAC)` on the left `xl:col-span-5`, `Server settings` on the right `xl:col-span-7`).
- **Docs** (`/docs`): Searchable in-app feature registry (`src/lib/docs-features.ts`) mirrored with the repository documentation.

The UI shows only values the backend reported. A missing verdict, score, pillar, requester IP or latency is rendered as "not evaluated" / "unknown" in a neutral style; a green `GO` appears only when the backend returned a `GO` verdict. Sign-off ("Approve for deployment" is offered only for `GO` / `CONDITIONAL_GO`; a `NO_GO` run can only be blocked) changes the UI only after the backend confirms it, using the echoed `approval_status`, and only for the run the request was sent for. A cancelled run shows its partial results and never a gate decision.

## Design System (`02-graphite-refined`)

Defined once in `src/app/globals.css` (Tailwind v4 `@theme static`, so every variable stays in `:root`); components use the generated utilities (`bg-rh-surface`, `text-rh-muted`, `border-rh-line`, ...) and never hard-coded colours.

- **Themes**:
  - **Dark graphite (default)**: `#14161a` background (`rh-bg`), `#1a1d22` surface (`rh-surface`), `#22262d` raised (`rh-raised`), `#32373f` line (`rh-line`), `#e9e7e1` text (`rh-text`), `#9d9a92` muted (`rh-muted`).
  - **Light bone (`[data-theme="light"]`)**: `#f4f2ee` background, `#fbfaf7` surface, `#1e2126` text.
  - **System mode**: Follows OS `prefers-color-scheme`.
- **Accents & Verdict Modes**:
  - 4 selectable accents: **Saffron** (`#e0a03c`, ink `#1a1305` via `--rh-on-primary`), **Signal red**, **Kelp**, and **Plum**.
  - Colour-blind safe verdict mode for `GO` / `CONDITIONAL_GO` / `NO_GO` status indicators.
- **Surfaces, Motion & Controls**:
  - Frosted glass (`rh-glass`), specular inner borders (`rh-specular`), and staggered bento animations (`rh-stagger-*`).
  - Consistent button primitives: `BTN_PRIMARY`, `BTN_SECONDARY`, and `BTN_GHOST` (`rounded-[6px]`, `min-h-9`).
- **Type & Shape**:
  - IBM Plex Sans (400, 500, 600) for UI and IBM Plex Mono (400, 500) for code/URLs/cURL/IDs via `next/font/google` in `src/app/layout.tsx` (`--font-sans` / `--font-mono`).
  - Global, unlayered `:focus-visible` ring (`2px` `rh-primary`, `--rh-focus-offset`), `prefers-reduced-motion` support, and keyboard-operable tabs/steppers.

## Brand assets & icons

High-resolution SVG and multi-resolution PNG/ICO branding assets live in `public/` and are mirrored in `../docs/assets/`:

- `public/icon.svg`: Scalable vector emblem.
- `public/logo.svg`: Horizontal logo lockup combining the emblem and "ReadyHai" typography.
- `public/favicon.ico`, `public/favicon-16x16.png`, `public/favicon-32x32.png`: Multi-resolution favicon and PNG browser tab icons.
- `public/apple-touch-icon.png`: 180x180 iOS and iPadOS home-screen touch icon.
- `public/icon-192.png`, `public/icon-512.png`: PWA app icons.
- `public/site.webmanifest`: Web Application Manifest.

These assets are wired into Next.js App Router metadata in `src/app/layout.tsx` (`icons` and `manifest: "/site.webmanifest"`).

## Development

**Node 24** is required for lint, typecheck, and tests (CI uses Node 24). On a machine whose default `node` is older, put Node 24 first on `PATH` (for example `nvm use 24`).

```bash
npm ci                    # install exactly what package-lock.json says
npm run dev               # Next.js dev server on http://localhost:3000
npm run build             # production standalone bundle
npm start                 # serve the production build
npm run lint              # eslint (eslint-config-next)
npx tsc --noEmit          # type check (CI runs it)
npm test                  # vitest run: jsdom, Testing Library, src/**/*.test.{ts,tsx}
```

CI (`.github/workflows/ci.yml`, job `frontend`) runs `npm ci`, `npm run lint`, `npx tsc --noEmit`, and `npm test` on Node 24. The Vitest suite comprises **46 test files and 564 tests** (`npx tsc --noEmit && npm test`).

The dev server proxies `/api/*` to the ReadyHai backend (`http://127.0.0.1:8080` by default); start the backend first (`READYHAI_TOKEN=... readyhai serve`).

## API authentication

Every backend `/api/*` route (everything except `/health`) requires `Authorization: Bearer <token>`.

1. Open the UI and set the API token via **Settings** (or the header token prompt).
2. Paste the backend bearer token and save. It is stored in this browser's `localStorage` (key `readyhai_api_token`) and attached to every request by `src/lib/api.ts`; if storage is blocked it is kept in memory for the session.
3. After any `401`, a banner asks you to set (or replace) the token; the failing view recovers once a valid token is saved.

Notes:

- **Server-side token.** The `/api/*` proxy (`src/app/api/[...path]/route.ts`) forwards the browser's `Authorization` header unchanged. When the UI container itself has `READYHAI_TOKEN` (the compose file passes it), the proxy attaches it to requests that carry no `Authorization` header, so nothing has to be pasted into the browser. That also means anyone who can reach the UI port can use the API: compose publishes it on `127.0.0.1` only; do not expose the UI beyond loopback without authentication in front of it. A token set in the browser takes precedence.
- **Reports.** Links cannot send headers from a plain `<a>` or `<iframe>`, so reports (HTML, Markdown, SARIF, JSON, JUnit) are fetched with the token and opened or downloaded as blobs. HTML reports are shown in an iframe sandboxed without `allow-scripts` and `allow-same-origin` (also when opened in a new tab, via a script-free wrapper page), and the backend serves them with a CSP that has no `script-src`; non-HTML files are downloaded.
- Copy buttons go through `src/lib/clipboard.ts`: Clipboard API, then an `execCommand` fallback (plain http), then a notice; "Copied" is shown only when the copy really worked.

## Environment configuration

| Variable | Default | Purpose |
|---|---|---|
| `READYHAI_BACKEND_URL` | `http://127.0.0.1:8080` | URL of the ReadyHai REST API backend (compose: `http://readyhai:8080`) |
| `READYHAI_TOKEN` | unset | Optional server-side bearer token the proxy attaches (see above) |
| `PORT` | `3000` | Port for the Next.js server |

## Docker

The frontend image is a multi-stage standalone build (`Dockerfile`: `node:24-slim`, non-root user `readyhai`, UID 10001, `HOSTNAME=0.0.0.0`). Published as `ghcr.io/deziss/readyhai-frontend`.

```bash
docker build -t readyhai-frontend:local .
docker run -d --rm -p 3000:3000 -e READYHAI_BACKEND_URL=http://host.docker.internal:8080 readyhai-frontend:local
```

In the ReadyHai full-stack compose setup (from the project root, after `cp .env.example .env` and `cp scope.example.toml scope.toml`):

```bash
docker compose up -d      # backend on 127.0.0.1:8080, this UI on 127.0.0.1:3000
```

The frontend sits on the `edge` network only, so it cannot reach the Docker socket proxy.

## License

Distributed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
See [`LICENSE`](LICENSE) for complete terms.
