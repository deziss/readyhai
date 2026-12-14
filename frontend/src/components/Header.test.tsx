import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Header } from "./Header";

vi.mock("@/lib/cache", () => ({
  useCachedApi: () => ({ data: { status: "online", model: "qwen3.8-flash-next", provider: "vllm", latency_ms: 42 } }),
}));

vi.mock("@/lib/prefs", () => ({
  pollIntervalMs: () => null,
  usePrefs: () => ({}),
}));

vi.mock("./QuickToggles", () => ({
  QuickToggles: () => <div data-testid="quick-toggles" />,
}));

vi.mock("./ApiTokenSettings", () => ({
  ApiTokenSettings: () => <div data-testid="api-token-settings" />,
}));

describe("Header navigation", () => {
  it("renders primary tabs and moves secondary views into the More dropdown", () => {
    const onViewChange = vi.fn();
    render(
      <Header
        currentTarget="http://localhost:3000"
        activeView="dashboard"
        onViewChange={onViewChange}
        scansCount={4}
      />
    );

    expect(screen.getByRole("button", { name: "Dashboard" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Agent studio" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "UI & UX" })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Scans/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Vulns" })).toBeTruthy();

    // Secondary items are hidden until More is clicked
    expect(screen.queryByRole("menuitem", { name: "Network lab" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "More" }));

    expect(screen.getByRole("menuitem", { name: "Network lab" })).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: "Toolbox" })).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: "Fleet" })).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: "Settings" })).toBeTruthy();
    expect(screen.getByRole("menuitem", { name: "Docs" })).toBeTruthy();

    fireEvent.click(screen.getByRole("menuitem", { name: "Network lab" }));
    expect(onViewChange).toHaveBeenCalledWith("network_lab");

    fireEvent.click(screen.getByRole("button", { name: "More" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Toolbox" }));
    expect(onViewChange).toHaveBeenCalledWith("toolbox");
  });
});
