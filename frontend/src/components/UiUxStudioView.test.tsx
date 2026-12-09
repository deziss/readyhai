import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach } from "vitest";
import { UiUxStudioView } from "./UiUxStudioView";

const mockApiRequest = vi.fn();

vi.mock("@/lib/api", () => ({
  apiRequest: (...args: unknown[]) => mockApiRequest(...args),
  errorText: (_res: unknown, fallback: string) => fallback,
  notify: vi.fn(),
}));

vi.mock("@/lib/cache", () => ({
  invalidate: vi.fn(),
}));

describe("UiUxStudioView", () => {
  beforeEach(() => {
    mockApiRequest.mockReset();
    mockApiRequest.mockResolvedValue({ ok: true, data: { scans: [] } });
  });

  it("renders UI & UX controls and submits POST /api/scans with qa_mode, browsers, lighthouse, and vl_ui", async () => {
    render(<UiUxStudioView initialTarget="http://localhost:3000" />);

    expect(screen.getByRole("heading", { name: "UI & UX Testing" })).toBeTruthy();
    expect((screen.getByLabelText("Chromium") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("Firefox") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("WebKit") as HTMLInputElement).checked).toBe(true);

    mockApiRequest.mockResolvedValueOnce({
      ok: true,
      data: { id: "20261209-uiux-1", state: "queued" },
    });

    fireEvent.click(screen.getByRole("button", { name: /Run UI & UX test/i }));

    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/scans",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            target: "http://localhost:3000",
            profile: "standard",
            qa_mode: true,
            browsers: ["chromium", "firefox", "webkit"],
            lighthouse: true,
            vl_ui: true,
          }),
        })
      );
    });
  });

  it("loads UI & UX audit results from GET /api/scans/{id} when a recent run is clicked", async () => {
    mockApiRequest.mockImplementation(async (path: string) => {
      if (path === "/api/scans") {
        return {
          ok: true,
          data: {
            scans: [
              {
                id: "20261209-uiux-2",
                target: "https://example.com",
                profile: "standard",
                verdict: "PASS",
                state: "done",
              },
            ],
          },
        };
      }
      if (path === "/api/scans/20261209-uiux-2") {
        return {
          ok: true,
          data: {
            id: "20261209-uiux-2",
            verdict: "PASS",
            finished: "2026-12-09T06:00:00Z",
            qa: {
              ui_ux_rating: {
                ui_score: 88,
                ux_score: 84,
                overall_score: 86,
                grade: "B",
              },
            },
          },
        };
      }
      return { ok: true, data: { queue: [], running: [], history: [] } };
    });

    render(<UiUxStudioView initialTarget="https://example.com" />);

    const runBtn = await screen.findByRole("button", { name: /https:\/\/example\.com/i });
    fireEvent.click(runBtn);

    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/scans/20261209-uiux-2",
        expect.objectContaining({ label: "Load UI/UX run" })
      );
    });
    expect(await screen.findByText("88")).toBeTruthy();
  });
});
