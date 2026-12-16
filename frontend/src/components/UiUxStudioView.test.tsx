import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach } from "vitest";
import { UiUxStudioView } from "./UiUxStudioView";

const mockApiRequest = vi.fn();

vi.mock("@/lib/api", () => ({
  apiRequest: (...args: unknown[]) => mockApiRequest(...args),
  errorText: (_res: unknown, fallback: string) => fallback,
  getApiToken: () => "",
  notify: vi.fn(),
}));

vi.mock("@/lib/cache", () => ({
  invalidate: vi.fn(),
}));

describe("UiUxStudioView", () => {
  beforeEach(() => {
    mockApiRequest.mockReset();
    mockApiRequest.mockResolvedValue({
      ok: true,
      data: {
        section: "ui_ux",
        label: "UI & UX",
        paused: false,
        queue: [],
        running: [],
        history: [],
        policy: {
          user_concurrent_sections: 1,
          agent_simultaneous_sections: true,
          active_user_section: null,
          active_user_task_id: null,
          active_agent_sections: [],
        },
      },
    });
  });

  it("renders UI & UX controls and routes Run UI & UX test through POST /api/sections/ui_ux/tasks", async () => {
    render(<UiUxStudioView initialTarget="http://localhost:3000" />);

    expect(screen.getByRole("heading", { name: "UI & UX Testing" })).toBeTruthy();
    expect((screen.getByLabelText("Chromium") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("Firefox") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("WebKit") as HTMLInputElement).checked).toBe(true);

    mockApiRequest.mockResolvedValueOnce({
      ok: true,
      data: {
        enqueued: [
          {
            id: "task-uiux-1",
            section: "ui_ux",
            title: "UI & UX · http://localhost:3000",
            target: "http://localhost:3000",
            kind: "ui_ux_audit",
            actor: "user",
            sequence: 1,
            status: "queued",
            created_at: "2026-12-10T05:00:00Z",
          },
        ],
      },
    });

    fireEvent.click(screen.getByRole("button", { name: /Run UI & UX test/i }));

    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/sections/ui_ux/tasks",
        expect.objectContaining({
          method: "POST",
          headers: { "X-ReadyHai-Section": "ui_ux" },
          json: expect.objectContaining({
            target: "http://localhost:3000",
            kind: "ui_ux_audit",
            payload: expect.objectContaining({
              profile: "standard",
              browsers: ["chromium", "firefox", "webkit"],
              lighthouse: true,
              vl_ui: true,
            }),
          }),
        })
      );
    });
    expect(mockApiRequest).not.toHaveBeenCalledWith("/api/scans", expect.anything());
  });

  it("opens with the shared subbar and adds the queue count once it is known", async () => {
    render(<UiUxStudioView initialTarget="http://localhost:3000" />);

    // The view is named once in the subbar (h2) and the rail keeps its own h1; both coexist.
    const subbarTitle = await screen.findByRole("heading", { name: "UI & UX" });
    const subbar = subbarTitle.parentElement?.parentElement as HTMLElement;
    expect(within(subbar).getByText("Qwen3-VL + Playwright")).toBeTruthy();

    // The count comes from the queue snapshot, so it appears only after the first fetch answers
    // (0 is the honest answer here: the stubbed queue is empty).
    await waitFor(() => expect(within(subbar).getByText("0 tasks")).toBeTruthy());
    expect(screen.getByRole("heading", { name: "UI & UX Testing" })).toBeTruthy();
  });

  it("loads UI & UX audit results from GET /api/scans/{id} when opened from History & Reports", async () => {
    mockApiRequest.mockImplementation(async (path: string) => {
      if (path === "/api/sections/ui_ux/tasks") {
        return {
          ok: true,
          data: {
            section: "ui_ux",
            label: "UI & UX",
            paused: false,
            queue: [],
            running: [],
            history: [
              {
                id: "task-uiux-2",
                section: "ui_ux",
                title: "UI & UX · https://example.com",
                target: "https://example.com",
                kind: "ui_ux_audit",
                actor: "user",
                sequence: 1,
                status: "done",
                verdict: "PASS",
                linked_run_id: "20261209-uiux-2",
                created_at: "2026-12-09T05:59:00Z",
                finished_at: "2026-12-09T06:00:00Z",
              },
            ],
            policy: {
              user_concurrent_sections: 1,
              agent_simultaneous_sections: true,
              active_user_section: null,
              active_user_task_id: null,
              active_agent_sections: [],
            },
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

    const historyTab = await screen.findByRole("button", { name: /History & Reports/i });
    fireEvent.click(historyTab);

    const openBtn = await screen.findByRole("button", { name: /^Open$/i });
    fireEvent.click(openBtn);

    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/scans/20261209-uiux-2",
        expect.objectContaining({ label: "Load UI/UX run" })
      );
    });
    expect(await screen.findByText("88")).toBeTruthy();
  });
});
