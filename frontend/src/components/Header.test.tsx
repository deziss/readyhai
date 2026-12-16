import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Header } from "./Header";

vi.mock("@/lib/cache", () => ({
  useCachedApi: () => ({ data: { status: "online", model: "qwen3.8-flash-next", provider: "vllm", latency_ms: 42 } }),
}));

const setPref = vi.fn();
vi.mock("@/lib/prefs", () => ({
  pollIntervalMs: () => null,
  usePrefs: () => ({ theme: "dark", density: "comfortable", motion: true }),
  setPref: (...args: unknown[]) => setPref(...args),
}));

vi.mock("./QuickToggles", () => ({
  QuickToggles: () => <div data-testid="quick-toggles" />,
}));

vi.mock("./ApiTokenSettings", () => ({
  ApiTokenSettings: () => <div data-testid="api-token-settings" />,
}));

describe("Header mobile affordances (phase 5)", () => {
  it("hides the nav button while the rail is on screen", () => {
    render(<Header currentTarget="t" onOpenNav={() => {}} showNavButton={false} onOpenCommands={() => {}} />);
    expect(document.getElementById("topbar-nav-toggle")).toBeNull();
    expect(document.getElementById("topbar-command-trigger")).toBeTruthy();
  });

  it("shows a hamburger that opens the drawer, with the palette named by its real modifier", () => {
    const openNav = vi.fn();
    const openCmd = vi.fn();
    render(<Header currentTarget="t" onOpenNav={openNav} showNavButton onOpenCommands={openCmd} modifierKey={"\u2318"} />);
    fireEvent.click(document.getElementById("topbar-nav-toggle")!);
    expect(openNav).toHaveBeenCalledTimes(1);
    const cmd = document.getElementById("topbar-command-trigger")!;
    expect(cmd.getAttribute("aria-label")).toContain("Ctrl K".replace("Ctrl", "\u2318"));
    fireEvent.click(cmd);
    expect(openCmd).toHaveBeenCalledTimes(1);
  });

  it("renders neither phone control when nothing was passed", () => {
    render(<Header currentTarget="t" />);
    expect(document.getElementById("topbar-nav-toggle")).toBeNull();
    expect(document.getElementById("topbar-command-trigger")).toBeNull();
  });
});

describe("Header topbar (phase 1B)", () => {
  it("no longer renders view tabs: navigation belongs to the rail", () => {
    render(<Header currentTarget="http://localhost:3000" />);
    expect(screen.queryByRole("button", { name: "Dashboard" })).toBeNull();
    expect(screen.queryByRole("button", { name: "More" })).toBeNull();
  });

  it("shows the target chip and hands clicks to the caller", () => {
    const onTargetClick = vi.fn();
    render(<Header currentTarget="http://localhost:3000" onTargetClick={onTargetClick} />);
    const chip = screen.getByRole("button", { name: /Target/ });
    expect(chip.textContent).toContain("localhost:3000");
    fireEvent.click(chip);
    expect(onTargetClick).toHaveBeenCalledTimes(1);
  });

  it("cycles the theme from the topbar toggle", () => {
    render(<Header currentTarget="" />);
    fireEvent.click(screen.getByRole("button", { name: /Colour theme: Dark/ }));
    expect(setPref).toHaveBeenCalledWith("theme", "light");
  });

  it("toggles motion from the topbar", () => {
    render(<Header currentTarget="" />);
    fireEvent.click(screen.getByRole("button", { name: /Animations on/ }));
    expect(setPref).toHaveBeenCalledWith("motion", false);
  });

  it("reveals model details from the status chip", () => {
    render(<Header currentTarget="" />);
    fireEvent.click(screen.getByRole("button", { name: /Model/ }));
    expect(screen.getByText("qwen3.8-flash-next")).toBeTruthy();
  });
});
