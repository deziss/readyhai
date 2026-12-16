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

  it("follows initialTarget only for absolute http(s) targets", async () => {
    const { rerender } = render(<UiUxStudioView initialTarget="http://localhost:3000" />);
    const field = screen.getByLabelText("Target URL") as HTMLInputElement;
    expect(field.value).toBe("http://localhost:3000");

    // A new absolute target from the shell (e.g. opening a run elsewhere) takes over the field.
    rerender(<UiUxStudioView initialTarget="https://app-staging.nuhire.in/" />);
    expect(field.value).toBe("https://app-staging.nuhire.in/");

    // Anything that is not an absolute http(s) URL must not clobber what the operator typed.
    fireEvent.change(field, { target: { value: "http://127.0.0.1:8080" } });
    rerender(<UiUxStudioView initialTarget="" />);
    expect(field.value).toBe("http://127.0.0.1:8080");
  });

  it("tracks a started task from the queue snapshot: links the run, then goes idle on completion", async () => {
    // The enqueue reply has no linked run; the run id and the finish both arrive through the
    // polled snapshot, which is the path the deferred tracking effect drives.
    let phase: "idle" | "running" | "done" = "idle";
    const policy = {
      user_concurrent_sections: 1,
      agent_simultaneous_sections: true,
      active_user_section: null,
      active_user_task_id: null,
      active_agent_sections: [],
    };
    const taskWire = (over: Record<string, unknown>) => ({
      id: "task-uiux-9",
      section: "ui_ux",
      title: "UI & UX · http://localhost:3000",
      target: "http://localhost:3000",
      kind: "ui_ux_audit",
      actor: "user",
      sequence: 1,
      created_at: "2026-12-10T05:00:00Z",
      ...over,
    });
    mockApiRequest.mockImplementation(async (path: string, opts?: { method?: string }) => {
      if (path === "/api/sections/ui_ux/tasks" && opts?.method === "POST") {
        return {
          ok: true,
          data: { enqueued: [taskWire({ status: "queued" })] },
        };
      }
      if (path === "/api/sections/ui_ux/tasks") {
        const base = {
          section: "ui_ux",
          label: "UI & UX",
          paused: false,
          queue: [],
          running: [],
          history: [],
          policy,
        };
        if (phase === "running") {
          return {
            ok: true,
            data: { ...base, running: [taskWire({ status: "running", linked_run_id: "run-9" })] },
          };
        }
        if (phase === "done") {
          return {
            ok: true,
            data: { ...base, history: [taskWire({ status: "done", linked_run_id: "run-9" })] },
          };
        }
        return { ok: true, data: base };
      }
      if (path === "/api/scans/run-9") {
        return { ok: true, data: { id: "run-9", verdict: "PASS", finished: "2026-12-10T05:02:00Z" } };
      }
      return { ok: true, data: { queue: [], running: [], history: [] } };
    });

    render(<UiUxStudioView initialTarget="http://localhost:3000" />);
    fireEvent.click(screen.getByRole("button", { name: /Run UI & UX test/i }));
    await waitFor(() =>
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/sections/ui_ux/tasks",
        expect.objectContaining({ method: "POST" })
      )
    );

    // Snapshot says the task is running and linked to run-9 → the view adopts that run id.
    phase = "running";
    fireEvent.click(screen.getByRole("button", { name: "Refresh UI & UX queue" }));
    const auditHeading = await screen.findByRole("heading", { name: "UI & UX Audit Results" });
    const resultsRow = auditHeading.parentElement?.parentElement as HTMLElement;
    await waitFor(() => expect(within(resultsRow).getByText("run-9")).toBeTruthy());

    // Snapshot says the task finished → the runner stops showing as busy.
    phase = "done";
    fireEvent.click(screen.getByRole("button", { name: "Refresh UI & UX queue" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Run UI & UX test/i })).toBeTruthy()
    );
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

  it("shows a designed empty state with an actionable next step when no run is open", async () => {
    // No activeRunId: results area must be a comp `.rh-empty` (title + why + one primary action),
    // not a bare sentence and not fake zeros.
    const { container } = render(<UiUxStudioView initialTarget="http://localhost:3000" />);

    const empty = container.querySelector(".rh-empty") as HTMLElement;
    expect(empty).toBeTruthy();
    expect(empty.querySelector(".rh-empty__title")?.textContent).toContain("No UI & UX results yet");
    expect(empty.querySelector(".rh-empty__detail")?.textContent).toContain("once a run finishes");

    const start = within(empty).getByRole("button", {
      name: /Start a UI & UX run/i,
    }) as HTMLButtonElement;
    expect(start.disabled).toBe(false);
    // secondary action also present (queue), and the empty state claims nothing measured
    expect(within(empty).getByRole("button", { name: /Queue it behind/i })).toBeTruthy();
    expect(empty.textContent).not.toMatch(/\b0\b/);

    // actionable: the primary button wires to the same launch flow as the rail button
    mockApiRequest.mockReset();
    mockApiRequest.mockResolvedValue({ ok: true, data: { task_id: "t-1", position: 1 } });
    fireEvent.click(start);
    await waitFor(() =>
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/sections/ui_ux/tasks",
        expect.objectContaining({ method: "POST" })
      )
    );
  });

});
