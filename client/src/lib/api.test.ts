import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import {
  apiClient,
  AuthenticationError,
  BackendConnectionError,
  BackendTimeoutError,
  HttpApiError,
  normalizeDashboardData,
  validateTauriConnection,
} from "./api";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("Tauri connection validation & API client resilience", () => {
  it("validates loopback URL, port range, token, and data directory", () => {
    assert.doesNotThrow(() =>
      validateTauriConnection({
        url: "http://127.0.0.1:18420",
        port: 18420,
        token: "abcdef1234567890",
        data_dir: "/tmp/cti-app-data",
        os: "linux",
        healthy: true,
        starting: false,
        launch_mode: "sidecar",
      })
    );

    assert.throws(
      () =>
        validateTauriConnection({
          url: "https://evil.example.com:18420",
          port: 18420,
          token: "abcdef1234567890",
          data_dir: "/tmp/cti-app-data",
          os: "linux",
          healthy: true,
          starting: false,
          launch_mode: "sidecar",
        }),
      /non-loopback/
    );

    assert.throws(
      () =>
        validateTauriConnection({
          url: "http://127.0.0.1:18420",
          port: 0,
          token: "abcdef1234567890",
          data_dir: "/tmp/cti-app-data",
          os: "windows",
          healthy: true,
          starting: false,
          launch_mode: "sidecar",
        }),
      /Invalid local backend port/
    );

    assert.throws(
      () =>
        validateTauriConnection({
          url: "http://127.0.0.1:18420",
          port: 18420,
          token: "",
          data_dir: "/tmp/cti-app-data",
          os: "windows",
          healthy: true,
          starting: false,
          launch_mode: "sidecar",
        }),
      /authentication token/
    );
  });

  it("normalizes missing or empty dashboard API fields safely", () => {
    const normalized = normalizeDashboardData(
      {
        runtime: { mode: "tauri-python", os: "windows", backend_healthy: true },
        stats: { total_processed: 3 },
      },
      apiClient.getStatus()
    );

    assert.equal(normalized.runtime.mode, "tauri-python");
    assert.equal(normalized.runtime.os, "windows");
    assert.equal(normalized.stats.storage_mode, "sqlite-wal");
    assert.equal(normalized.stats.total_processed, 3);
    assert.equal(normalized.stats.total_vulnerabilities, 0);
    assert.deepEqual(normalized.vulnerabilities, []);
    assert.deepEqual(normalized.iocs, []);
    assert.deepEqual(normalized.campaigns, []);
    assert.deepEqual(normalized.tools, []);
    assert.deepEqual(normalized.installed_store_tools, []);
    assert.deepEqual(normalized.jobs, []);
    assert.deepEqual(normalized.audit_logs, []);
  });

  it("maps HTTP 401 to AuthenticationError and network failures to BackendConnectionError", async () => {
    globalThis.fetch = (async (url: string | URL | Request) => {
      const urlStr = String(url);
      if (urlStr.endsWith("/health")) {
        return new Response(
          JSON.stringify({ status: "ok", os: "linux", db_path: "/tmp/db.sqlite", db_available: true, version: "1.1.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ detail: "unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;

    await assert.rejects(() => apiClient.getDashboard(), (err: unknown) => {
      assert.ok(err instanceof AuthenticationError);
      return true;
    });

    globalThis.fetch = (async () => {
      throw new TypeError("Failed to fetch");
    }) as typeof fetch;

    await assert.rejects(() => apiClient.getDashboard(), (err: unknown) => {
      assert.ok(err instanceof BackendConnectionError);
      assert.match(err.message, /Unable to reach local backend|Health check failed/);
      return true;
    });
  });

  it("distinguishes timeout errors and non-401 HTTP API errors cleanly", async () => {
    globalThis.fetch = (async (url: string | URL | Request) => {
      const urlStr = String(url);
      if (urlStr.endsWith("/health")) {
        return new Response(
          JSON.stringify({ status: "ok", os: "linux", db_available: true, version: "1.1.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new DOMException("The operation was aborted", "AbortError");
    }) as typeof fetch;

    await assert.rejects(() => apiClient.getDashboard(), (err: unknown) => {
      assert.ok(err instanceof BackendTimeoutError);
      return true;
    });

    globalThis.fetch = (async (url: string | URL | Request) => {
      const urlStr = String(url);
      if (urlStr.endsWith("/health")) {
        return new Response(
          JSON.stringify({ status: "ok", os: "linux", db_available: true, version: "1.1.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ detail: "Explicit user authorization required" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;

    await assert.rejects(() => apiClient.runTool("nmap", { target: "127.0.0.1", authorized: false }), (err: unknown) => {
      assert.ok(err instanceof HttpApiError);
      assert.equal(err.status, 403);
      return true;
    });
  });

  it("never exposes tokens inside sanitized diagnostics output", () => {
    apiClient.setManualToken("super-secret-local-token-xyz");
    const report = JSON.stringify(apiClient.getSanitizedDiagnostics("unavailable"));
    assert.equal(report.includes("super-secret-local-token-xyz"), false);
  });
});
