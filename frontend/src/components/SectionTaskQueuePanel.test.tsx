import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { SectionTaskQueuePanel } from "./SectionTaskQueuePanel";
import type { SectionPolicyStatus, SectionTask } from "@/types/sectionQueue";

const POLICY: SectionPolicyStatus = {
  user_concurrent_sections: 1,
  agent_simultaneous_sections: true,
  active_user_section: null,
  active_user_task_id: null,
  active_agent_sections: [],
  paused_sections: [],
};

const QUEUED: SectionTask[] = [
  {
    id: "ui_ux-1",
    section: "ui_ux",
    title: "UI & UX · example.com",
    target: "https://example.com",
    kind: "ui_ux_audit",
    actor: "user",
    sequence: 1,
    status: "queued",
    created_at: "2026-12-09T10:00:00Z",
  },
  {
    id: "ui_ux-2",
    section: "ui_ux",
    title: "UI & UX · example.org",
    target: "https://example.org",
    kind: "ui_ux_audit",
    actor: "user",
    sequence: 2,
    status: "queued",
    created_at: "2026-12-09T10:00:05Z",
  },
];

const HISTORY: SectionTask[] = [
  {
    id: "ui_ux-0",
    section: "ui_ux",
    title: "UI & UX · completed.example",
    target: "https://completed.example",
    kind: "ui_ux_audit",
    actor: "user",
    sequence: 0,
    status: "done",
    created_at: "2026-12-09T09:50:00Z",
    finished_at: "2026-12-09T09:51:00Z",
    verdict: "PASS",
    summary: "Grade A · 0 critical",
  },
];

describe("SectionTaskQueuePanel", () => {
  it("renders ordered queued tasks, policy note, and triggers sequence reorder + pause", () => {
    const onReorder = vi.fn();
    const onRemove = vi.fn();
    const onTogglePause = vi.fn();
    render(
      <SectionTaskQueuePanel
        section="ui_ux"
        sectionLabel="UI & UX"
        queue={QUEUED}
        running={[]}
        history={HISTORY}
        policy={POLICY}
        paused={false}
        onReorder={onReorder}
        onTogglePause={onTogglePause}
        onRemove={onRemove}
      />
    );

    expect(screen.getByText(/Only Agents run all sections simultaneously/i)).toBeTruthy();
    expect(screen.getByText("#1")).toBeTruthy();
    expect(screen.getByText("#2")).toBeTruthy();

    const moveUpButtons = screen.getAllByRole("button", { name: /Move task up/i });
    fireEvent.click(moveUpButtons[1]);
    expect(onReorder).toHaveBeenCalledWith("ui_ux-2", "up");

    const moveDownButtons = screen.getAllByRole("button", { name: /Move task down/i });
    fireEvent.click(moveDownButtons[0]);
    expect(onReorder).toHaveBeenCalledWith("ui_ux-1", "down");

    const moveBottomButtons = screen.getAllByRole("button", { name: /Move task to bottom/i });
    fireEvent.click(moveBottomButtons[0]);
    expect(onReorder).toHaveBeenCalledWith("ui_ux-1", "bottom");

    fireEvent.click(screen.getByRole("button", { name: /Pause UI & UX queue/i }));
    expect(onTogglePause).toHaveBeenCalledWith(true);
  });

  it("supports batch multi-task enqueue from Add multiple drawer", async () => {
    const onBatchEnqueue = vi.fn().mockResolvedValue([]);
    render(
      <SectionTaskQueuePanel
        section="ui_ux"
        sectionLabel="UI & UX"
        queue={[]}
        running={[]}
        history={[]}
        policy={POLICY}
        defaultKind="ui_ux_audit"
        defaultPayload={{ profile: "standard" }}
        onReorder={vi.fn()}
        onBatchEnqueue={onBatchEnqueue}
        onRemove={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /Add multiple/i }));
    const textarea = screen.getByLabelText(/Add multiple targets/i);
    fireEvent.change(textarea, {
      target: { value: "https://a.example\nhttps://b.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Queue batch/i }));

    await waitFor(() => {
      expect(onBatchEnqueue).toHaveBeenCalledWith([
        {
          title: "UI & UX · https://a.example",
          target: "https://a.example",
          kind: "ui_ux_audit",
          payload: { profile: "standard" },
        },
        {
          title: "UI & UX · https://b.example",
          target: "https://b.example",
          kind: "ui_ux_audit",
          payload: { profile: "standard" },
        },
      ]);
    });
  });

  it("switches to section history tab and renders Load + JSON/HTML/MD report actions", () => {
    const onOpenTask = vi.fn();
    render(
      <SectionTaskQueuePanel
        section="ui_ux"
        sectionLabel="UI & UX"
        queue={QUEUED}
        running={[]}
        history={HISTORY}
        policy={POLICY}
        onReorder={vi.fn()}
        onRemove={vi.fn()}
        onOpenTask={onOpenTask}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /History & Reports/i }));
    expect(screen.getByText(/completed\.example/i)).toBeTruthy();
    expect(screen.getByText("PASS")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /^Open$/i }));
    expect(onOpenTask).toHaveBeenCalledWith(HISTORY[0]);

    expect(screen.getByRole("button", { name: /JSON report/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /HTML report/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /MD report/i })).toBeTruthy();
  });

  it("renders Stop on running tasks and Stop all in header", () => {
    const onStop = vi.fn();
    const onCancelAll = vi.fn();
    const runningTask: SectionTask = {
      ...QUEUED[0],
      id: "task-run-1",
      status: "running",
      sequence: 0,
      target: "https://running.example",
    };

    render(
      <SectionTaskQueuePanel
        section="scans"
        sectionLabel="Scans"
        queue={QUEUED}
        running={[runningTask]}
        history={[]}
        policy={POLICY}
        onReorder={vi.fn()}
        onStop={onStop}
        onCancelAll={onCancelAll}
        onRemove={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /Stop running task/i }));
    expect(onStop).toHaveBeenCalledWith("task-run-1");

    fireEvent.click(screen.getByRole("button", { name: /Stop and cancel all Scans tasks/i }));
    expect(onCancelAll).toHaveBeenCalledTimes(1);
  });
});
