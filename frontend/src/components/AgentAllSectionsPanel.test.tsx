import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { AgentAllSectionsPanel } from "./AgentAllSectionsPanel";

const mockApiRequest = vi.fn();

vi.mock("@/lib/api", () => ({
  apiRequest: (...args: unknown[]) => mockApiRequest(...args),
  getApiToken: () => "",
  notify: vi.fn(),
}));

describe("AgentAllSectionsPanel", () => {
  beforeEach(() => {
    mockApiRequest.mockReset();
    mockApiRequest.mockImplementation(async (path: string) => {
      if (path === "/api/agent/sections/overview") {
        return {
          ok: true,
          data: {
            sections: [
              { section: "agent_studio", label: "Agent studio", paused: false, queue: [], running: [], history: [] },
              {
                section: "ui_ux",
                label: "UI & UX",
                paused: false,
                queue: [
                  { id: "u1", section: "ui_ux", title: "U1", target: "https://a.test", kind: "ui_ux_audit", actor: "agent", sequence: 1, status: "queued", created_at: "" },
                ],
                running: [],
                history: [],
              },
              { section: "scans", label: "Scans", paused: false, queue: [], running: [], history: [] },
              { section: "network_lab", label: "Network lab", paused: true, queue: [], running: [], history: [] },
              { section: "vulns", label: "Vulns", paused: false, queue: [], running: [], history: [] },
            ],
            policy: {
              user_concurrent_sections: 1,
              agent_simultaneous_sections: true,
              active_user_section: null,
              active_user_task_id: null,
              active_agent_sections: [],
              paused_sections: ["network_lab"],
            },
          },
        };
      }
      return { ok: true, data: { dispatched: [{}, {}, {}, {}, {}] } };
    });
  });

  it("renders all 5 section cards for Agent control and allows pause/resume & orchestrate", async () => {
    render(<AgentAllSectionsPanel defaultTarget="https://example.com" />);

    expect(await screen.findByTestId("agent-section-card-ui_ux")).toBeTruthy();
    expect(screen.getByTestId("agent-section-card-scans")).toBeTruthy();
    expect(screen.getByTestId("agent-section-card-network_lab")).toBeTruthy();
    expect(screen.getByTestId("agent-section-card-vulns")).toBeTruthy();
    expect(screen.getByTestId("agent-section-card-agent_studio")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Agent pause UI & UX/i }));
    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/agent/sections/control",
        expect.objectContaining({
          method: "POST",
          json: { action: "pause", section: "ui_ux" },
        })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: /Run All 5 Sections Simultaneously/i }));
    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/agent/orchestrate-sections",
        expect.objectContaining({ method: "POST" })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: /Agent stop all ui_ux/i }));
    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/api/agent/sections/control",
        expect.objectContaining({
          method: "POST",
          json: { action: "stop_all", section: "ui_ux" },
        })
      );
    });
  });
});
