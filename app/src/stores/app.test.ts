import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

describe("assistant workspace navigation", () => {
  let useApp: (typeof import("./app"))["useApp"];
  beforeAll(async () => {
    const saved = new Map<string, string>();
    vi.stubGlobal("localStorage", { getItem: (key: string) => saved.get(key) ?? null, setItem: (key: string, value: string) => saved.set(key, value), removeItem: (key: string) => saved.delete(key) });
    ({ useApp } = await import("./app"));
  });
  afterAll(() => vi.unstubAllGlobals());
  beforeEach(() => useApp.setState({ route: "home", workspaceRoute: "home", file: null, placement: null, recent: [] }));
  it("keeps the document and signature position while auxiliary tools are open", () => {
    useApp.getState().openFile("D:\\contract.pdf");
    const placement = { page: 2, x: 0.2, y: 0.6 };
    useApp.getState().setPlacement(placement);
    for (const route of ["certificates", "history", "settings", "services"] as const) {
      useApp.getState().setRoute(route);
      expect(useApp.getState().workspaceRoute).toBe("sign");
      expect(useApp.getState().file).toBe("D:\\contract.pdf");
      expect(useApp.getState().placement).toEqual(placement);
    }
    useApp.getState().setRoute(useApp.getState().workspaceRoute);
    expect(useApp.getState().route).toBe("sign");
  });
  it("returns to the assistant while retaining a document to resume, and clears it only on close", () => {
    useApp.getState().openFile("D:\\contract.pdf");
    useApp.getState().setRoute("home");
    expect(useApp.getState().file).toBe("D:\\contract.pdf");
    useApp.getState().openFile(null);
    expect(useApp.getState().file).toBeNull();
    expect(useApp.getState().route).toBe("home");
  });
  it("opens a dropped PDF above any auxiliary tool and resets its placement", () => {
    useApp.getState().setRoute("settings");
    useApp.getState().setPlacement({ page: 1, x: 0, y: 0 });
    useApp.getState().openFile("D:\\new.pdf");
    expect(useApp.getState().route).toBe("sign");
    expect(useApp.getState().workspaceRoute).toBe("sign");
    expect(useApp.getState().placement).toBeNull();
    expect(useApp.getState().recent).toEqual(["D:\\new.pdf"]);
  });
});
