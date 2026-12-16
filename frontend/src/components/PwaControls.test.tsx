import { render, screen, fireEvent, cleanup, waitFor, act } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PwaControls } from "./PwaControls";
import { registerServiceWorker, SERVICE_WORKER_URL } from "@/lib/pwa";

/*
 * The behaviour worth guarding here is the honesty, not the pixels: offline must be announced, the
 * install button must only ever exist when the browser actually offered it, and a rejected
 * registration must never throw into the app.
 */

function setOnline(value: boolean) {
  Object.defineProperty(navigator, "onLine", { value, configurable: true, writable: true });
}

function fireBeforeInstallPrompt() {
  const evt = new Event("beforeinstallprompt", { cancelable: true }) as Event & {
    prompt: ReturnType<typeof vi.fn>;
    userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
  };
  evt.prompt = vi.fn().mockResolvedValue(undefined);
  evt.userChoice = Promise.resolve({ outcome: "dismissed" as const });
  window.dispatchEvent(evt);
  return evt;
}

afterEach(cleanup);
beforeEach(() => {
  localStorage.clear();
  setOnline(true);
});

describe("registerServiceWorker", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    delete (navigator as unknown as { serviceWorker: unknown }).serviceWorker;
  });

  it("is a no-op when the browser has no service worker support", async () => {
    await expect(registerServiceWorker()).resolves.toBe(false);
  });

  it("never registers in a dev build, so hot reload is not served a stale bundle", async () => {
    vi.stubEnv("NODE_ENV", "development");
    const register = vi.fn();
    (navigator as unknown as { serviceWorker: unknown }).serviceWorker = { register };
    await expect(registerServiceWorker()).resolves.toBe(false);
    expect(register).not.toHaveBeenCalled();
  });

  it("stays silent on an insecure origin (a plain-http LAN deploy)", async () => {
    vi.stubEnv("NODE_ENV", "production");
    Object.defineProperty(window, "isSecureContext", { value: false, configurable: true });
    const register = vi.fn();
    (navigator as unknown as { serviceWorker: unknown }).serviceWorker = { register };
    await expect(registerServiceWorker()).resolves.toBe(false);
    expect(register).not.toHaveBeenCalled();
  });

  it("swallows a registration failure instead of throwing", async () => {
    vi.stubEnv("NODE_ENV", "production");
    Object.defineProperty(window, "isSecureContext", { value: true, configurable: true });
    (navigator as unknown as { serviceWorker: unknown }).serviceWorker = {
      register: vi.fn().mockRejectedValue(new Error("blocked")),
    };
    await expect(registerServiceWorker()).resolves.toBe(false);
  });

  it("registers the same scoped worker in production", async () => {
    vi.stubEnv("NODE_ENV", "production");
    Object.defineProperty(window, "isSecureContext", { value: true, configurable: true });
    const register = vi.fn().mockResolvedValue({});
    (navigator as unknown as { serviceWorker: unknown }).serviceWorker = { register };
    await expect(registerServiceWorker()).resolves.toBe(true);
    expect(register).toHaveBeenCalledWith(SERVICE_WORKER_URL, { scope: "/" });
  });
});

describe("<PwaControls>", () => {
  it("renders nothing while online with no install offer", async () => {
    const { container } = render(<PwaControls />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(container.textContent).toBe("");
    expect(screen.queryByTestId("offline-strip")).toBeNull();
  });

  it("announces offline, and does not let it be dismissed", async () => {
    setOnline(false);
    render(<PwaControls />);
    const strip = await screen.findByTestId("offline-strip");
    expect(strip.textContent).toContain("Offline.");
    expect(strip.textContent).toContain("nothing has been re-read since");
    expect(strip.getAttribute("role")).toBe("status");
    // No way to hide it: dismissing a stale-data warning would hide the warning.
    const buttons = strip.parentElement?.querySelectorAll("button") ?? [];
    expect(buttons.length).toBe(0);
  });

  it("shows no install button when the browser never fires beforeinstallprompt (Safari)", async () => {
    render(<PwaControls />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(document.getElementById("pwa-install")).toBeNull();
  });

  it("offers Install only after the browser fires the prompt, and calls prompt() on click", async () => {
    render(<PwaControls />);
    await act(async () => {
      await Promise.resolve();
    });
    const evt = fireBeforeInstallPrompt();
    const button = await screen.findByRole("button", { name: "Install" });
    fireEvent.click(button);
    await waitFor(() => expect(evt.prompt).toHaveBeenCalledTimes(1));
  });

  it("stops offering Install after a dismissal and remembers that", async () => {
    localStorage.setItem("readyhai_install_dismissed_v1", "yes");
    render(<PwaControls />);
    await act(async () => {
      await Promise.resolve();
    });
    fireBeforeInstallPrompt();
    await act(async () => {
      await Promise.resolve();
    });
    expect(document.getElementById("pwa-install")).toBeNull();
  });

  it("keeps a throw on storage from breaking the strip", async () => {
    const getItem = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage disabled");
    });
    render(<PwaControls />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.queryByTestId("offline-strip")).toBeNull();
    getItem.mockRestore();
  });
});
