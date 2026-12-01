import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";

import { createServer as createVite, type ProxyOptions } from "vite";
import { expect, it } from "vitest";

import config from "../vite.config";

it("routes the index and artifact reads to the same backend as engagement data", () => {
  const routes = config.server?.proxy;
  expect(routes?.["/dashboard"]).toEqual(routes?.["/engagements"]);
  expect(routes?.["/artifacts"]).toEqual(routes?.["/engagements"]);
  expect(routes?.["/engagements"]).toMatchObject({ target: "http://127.0.0.1:18000" });
});

function redirectTarget(proxy: string | ProxyOptions | undefined, target: string) {
  if (!proxy) throw new Error("missing development proxy route");
  return typeof proxy === "string" ? target : { ...proxy, target };
}

function proxyRequest(url: URL, headers: Record<string, string>) {
  return new Promise<number | undefined>((resolve, reject) => {
    const req = request(url, { headers }, (response) => {
      response.resume();
      response.on("end", () => resolve(response.statusCode));
    });
    req.on("error", reject);
    req.end();
  });
}

it("preserves the browser Host and Origin when proxying HTTP and WebSocket requests", async () => {
  const seen: Array<{ protocol: string; host?: string; origin?: string }> = [];
  const backend = createServer((req, res) => {
    seen.push({ protocol: "http", host: req.headers.host, origin: req.headers.origin });
    res.end("Acme");
  });
  backend.on("upgrade", (req, socket) => {
    seen.push({ protocol: "ws", host: req.headers.host, origin: req.headers.origin });
    socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
  });
  await new Promise<void>((resolve) => backend.listen(0, "127.0.0.1", resolve));
  const frontend = createServer();
  let vite: Awaited<ReturnType<typeof createVite>> | undefined;
  try {
    const { port: backendPort } = backend.address() as AddressInfo;
    const routes = config.server?.proxy;
    vite = await createVite({
      configFile: false,
      optimizeDeps: { noDiscovery: true, include: [] },
      server: {
        middlewareMode: { server: frontend },
        hmr: false,
        proxy: {
          "/engagements": redirectTarget(routes?.["/engagements"], `http://127.0.0.1:${backendPort}`),
          "/ws": redirectTarget(routes?.["/ws"], `ws://127.0.0.1:${backendPort}`),
        },
      },
    });
    frontend.on("request", vite.middlewares);
    await new Promise<void>((resolve) => frontend.listen(0, "127.0.0.1", resolve));
    const { port: vitePort } = frontend.address() as AddressInfo;
    const host = `127.0.0.1:${vitePort}`;
    const localOrigin = `http://${host}`;
    const foreignOrigin = "https://other.example";
    const upgrade = { Connection: "Upgrade", Upgrade: "websocket" };

    for (const origin of [localOrigin, foreignOrigin]) {
      expect(await proxyRequest(new URL("/engagements", localOrigin), { Origin: origin })).toBe(200);
      expect(await proxyRequest(new URL("/ws/engagements/acme", localOrigin), { ...upgrade, Origin: origin })).toBe(403);
    }
    expect(seen).toEqual([
      { protocol: "http", host, origin: localOrigin },
      { protocol: "ws", host, origin: localOrigin },
      { protocol: "http", host, origin: foreignOrigin },
      { protocol: "ws", host, origin: foreignOrigin },
    ]);
  } finally {
    await vite?.close();
    await new Promise<void>((resolve) => frontend.close(() => resolve()));
    await new Promise<void>((resolve) => backend.close(() => resolve()));
  }
});
