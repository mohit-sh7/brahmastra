import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";

// Configure test env before importing server.ts so OAuth origin checks use localhost
process.env["APP_URL"] = "http://127.0.0.1:3000";
process.env["BRAHMASTRA_API_KEY"] = "test-runtime-api-key";
process.env["BRAHMASTRA_ALLOWED_TARGETS"] = "allowed.example.test";
process.env["BRAHMASTRA_LIVE_RATE_LIMIT"] = "2";
process.env["BRAHMASTRA_PASSIVE_RATE_LIMIT"] = "2";

import { app, pinnedHeadRequest, resetRateLimits } from "../server.ts";
import { normalizePythonReport } from "../server/pythonBridge.ts";

describe("pythonBridge normalizePythonReport", () => {
  it("reports real filesScanned and mode=url for live scans", () => {
    const report = normalizePythonReport(
      {
        target: "https://allowed.example.test",
        modules_run: ["Module 1"],
        executive_summary: {
          files_scanned: 14,
          suppressed_findings: 2,
          total_risk_score: 5.5,
        },
        findings: [
          {
            id: "M1-HDR-CSP",
            title: "Missing CSP",
            module: "Module 1",
            severity: "MEDIUM",
            target: "https://allowed.example.test",
            description: "No CSP header.",
          },
        ],
      },
      "https://fallback.example.test",
      "live",
      Date.now() - 50,
      "live"
    );
    assert.equal(report.mode, "url");
    assert.equal(report.filesScanned, 14);
    assert.equal(report.suppressedCount, 2);
    assert.equal(report.findings.length, 1);
  });

  it("never invents filesScanned from findings.length when unavailable", () => {
    const report = normalizePythonReport(
      {
        target: "github:octocat/hello-world",
        modules_run: ["Module 2"],
        findings: [
          {
            id: "M2-1",
            title: "Finding 1",
            module: "Module 2",
            severity: "HIGH",
            target: "a.py",
            description: "desc",
          },
          {
            id: "M2-2",
            title: "Finding 2",
            module: "Module 2",
            severity: "LOW",
            target: "b.py",
            description: "desc",
          },
        ],
      },
      "github:octocat/hello-world",
      "main",
      Date.now() - 10,
      "drop"
    );
    assert.equal(report.mode, "drop");
    assert.equal(report.filesScanned, 0);
    assert.equal(report.findings.length, 2);
  });
});

describe("frontend/server.ts runtime security verification", () => {
  let server: http.Server;
  let baseUrl = "";
  let targetServer: http.Server;
  let targetPort = 0;
  let lastSeenHost = "";

  before(async () => {
    server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    targetServer = http.createServer((req, res) => {
      lastSeenHost = String(req.headers.host || "");
      res.writeHead(200, {
        "Content-Type": "text/plain",
        "X-Test-Pinned": "ok",
      });
      res.end();
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    targetPort = (targetServer.address() as AddressInfo).port;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) => targetServer.close(() => resolve()));
  });

  it("POST /api/backend/scan/live rejects unauthenticated callers with 401", async () => {
    resetRateLimits();
    const res = await fetch(`${baseUrl}/api/backend/scan/live`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "http://127.0.0.1:3000",
      },
      body: JSON.stringify({
        url: "https://allowed.example.test",
        confirm_ownership: true,
      }),
    });
    assert.equal(res.status, 401);
  });

  it("POST /api/backend/scan/live rejects unowned targets with 403", async () => {
    resetRateLimits();
    const res = await fetch(`${baseUrl}/api/backend/scan/live`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "http://127.0.0.1:3000",
        Authorization: "Bearer test-runtime-api-key",
      },
      body: JSON.stringify({
        url: "https://unowned.example.test",
        confirm_ownership: true,
      }),
    });
    assert.equal(res.status, 403);
  });

  it("POST /api/backend/scan/live enforces rate limits with 429", async () => {
    resetRateLimits();
    const statuses: number[] = [];
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`${baseUrl}/api/backend/scan/live`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://127.0.0.1:3000",
          Authorization: "Bearer test-runtime-api-key",
        },
        body: JSON.stringify({
          url: "https://unowned.example.test",
          confirm_ownership: true,
        }),
      });
      statuses.push(res.status);
    }
    assert.deepEqual(statuses, [403, 403, 429]);
  });

  it("POST /api/scan/passive rejects unauthenticated callers with 401", async () => {
    resetRateLimits();
    const res = await fetch(`${baseUrl}/api/scan/passive`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(res.status, 401);
  });

  it("POST /api/scan/passive blocks localhost and enforces rate limits with 429", async () => {
    resetRateLimits();
    const r1 = await fetch(`${baseUrl}/api/scan/passive`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-runtime-api-key",
      },
      body: JSON.stringify({ url: "http://localhost:8080" }),
    });
    assert.equal(r1.status, 200);
    const body1 = (await r1.json()) as { reachable: boolean; error?: string };
    assert.equal(body1.reachable, false);
    assert.match(body1.error || "", /SSRF/i);

    const r2 = await fetch(`${baseUrl}/api/scan/passive`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-runtime-api-key",
      },
      body: JSON.stringify({ url: "http://localhost:8080" }),
    });
    assert.equal(r2.status, 200);

    const r3 = await fetch(`${baseUrl}/api/scan/passive`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-runtime-api-key",
      },
      body: JSON.stringify({ url: "http://localhost:8080" }),
    });
    assert.equal(r3.status, 429);
  });

  it("pinnedHeadRequest connects directly to the validated IP while preserving Host header", async () => {
    const fakeUrl = new URL(`http://rebinding.example.test:${targetPort}/health`);
    const resp = await pinnedHeadRequest(fakeUrl, "127.0.0.1", 4, 3000);
    assert.equal(resp.status, 200);
    assert.equal(resp.headers["x-test-pinned"], "ok");
    assert.equal(lastSeenHost, `rebinding.example.test:${targetPort}`);
  });
});
