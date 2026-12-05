import { beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../../worker/index";

const environment = {
  ASSETS: { fetch: vi.fn(async () => new Response("asset")) },
  RATE_LIMITER: { limit: vi.fn(async () => ({ success: true })) },
};

function request(
  body: string,
  options: {
    method?: string;
    contentType?: string;
    contentLength?: string;
  } = {},
) {
  const headers = new Headers();
  if (options.contentType !== undefined)
    headers.set("Content-Type", options.contentType);
  if (options.contentLength !== undefined)
    headers.set("Content-Length", options.contentLength);
  return new Request("https://demo.example/api/dependency-advisories", {
    method: options.method ?? "POST",
    headers,
    body:
      options.method === "GET" || options.method === "HEAD" ? undefined : body,
  });
}

async function errorCode(response: Response): Promise<string> {
  const body = (await response.json()) as { error: { code: string } };
  return body.error.code;
}

const validDependency = {
  dependencies: [{ name: "requests", version: "2.31.0" }],
};

function advisoryFetchMock() {
  const fetchMock = vi.fn(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "https://api.osv.dev/v1/querybatch") {
        expect(init?.method).toBe("POST");
        expect(init?.headers).toEqual({
          "Content-Type": "application/json",
          Accept: "application/json",
        });
        expect(init?.redirect).toBe("manual");
        return Response.json({
          results: [{ vulns: [{ id: "PYSEC-2024-1" }] }],
        });
      }
      if (url === "https://api.osv.dev/v1/vulns/PYSEC-2024-1") {
        return Response.json({
          id: "PYSEC-2024-1",
          aliases: ["CVE-2024-12345"],
          summary: "Synthetic upstream advisory summary",
          published: "2024-01-01T00:00:00Z",
          modified: "2024-02-01T00:00:00Z",
          severity: [{ type: "CVSS_V3", score: "7.5" }],
          affected: [
            {
              package: { ecosystem: "PyPI", name: "requests" },
              ranges: [
                {
                  type: "ECOSYSTEM",
                  events: [{ introduced: "0" }, { fixed: "2.32.0" }],
                },
              ],
            },
          ],
          references: [{ type: "WEB", url: "https://example.org/advisory" }],
        });
      }
      throw new Error("Unapproved upstream URL was requested.");
    },
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn());
  environment.ASSETS.fetch.mockClear();
  environment.RATE_LIMITER.limit
    .mockReset()
    .mockResolvedValue({ success: true });
});

describe("dependency advisory Worker endpoint", () => {
  it("rejects methods other than POST", async () => {
    const response = await worker.fetch(
      request("", { method: "GET" }),
      environment,
    );
    expect(response.status).toBe(405);
    expect(await errorCode(response)).toBe("method_not_allowed");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("applies the configured approximate per-client rate limit and fails closed if unavailable", async () => {
    environment.RATE_LIMITER.limit.mockResolvedValueOnce({ success: false });
    const limited = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(limited.status).toBe(429);
    expect(await errorCode(limited)).toBe("rate_limited");
    expect(fetch).not.toHaveBeenCalled();

    environment.RATE_LIMITER.limit.mockRejectedValueOnce(
      new Error("synthetic binding error"),
    );
    const unavailable = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(unavailable.status).toBe(503);
    expect(await errorCode(unavailable)).toBe("rate_limit_unavailable");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("requires JSON content type", async () => {
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), { contentType: "text/plain" }),
      environment,
    );
    expect(response.status).toBe(415);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("rejects malformed JSON and invalid request shapes", async () => {
    const malformed = await worker.fetch(
      request("{", { contentType: "application/json" }),
      environment,
    );
    expect(malformed.status).toBe(400);
    const extra = await worker.fetch(
      request(
        JSON.stringify({
          ...validDependency,
          upstream: "https://attacker.example",
        }),
        { contentType: "application/json" },
      ),
      environment,
    );
    expect(extra.status).toBe(400);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("limits request bodies and package counts", async () => {
    const large = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
        contentLength: "9000",
      }),
      environment,
    );
    expect(large.status).toBe(413);
    const many = await worker.fetch(
      request(
        JSON.stringify({
          dependencies: Array.from({ length: 26 }, (_, index) => ({
            name: `pkg${index}`,
            version: "1",
          })),
        }),
        { contentType: "application/json" },
      ),
      environment,
    );
    expect(many.status).toBe(400);
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([
    [{ name: "not a name", version: "1.0" }],
    [{ name: "requests", version: ">=2.0" }],
    [{ name: "requests", version: "1..2" }],
    [{ name: "requests", version: "2.0", extra: "rejected" }],
  ])("rejects malformed package data %j", async (dependency) => {
    const response = await worker.fetch(
      request(JSON.stringify({ dependencies: [dependency] }), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(400);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("queries the fixed OSV endpoints and returns validated advisory details without caching", async () => {
    const fetchMock = advisoryFetchMock();
    const advisoryRequest = request(JSON.stringify(validDependency), {
      contentType: "application/json",
    });
    advisoryRequest.headers.set("CF-Connecting-IP", "203.0.113.8");
    const response = await worker.fetch(advisoryRequest, environment);
    const body = (await response.json()) as {
      status: string;
      dependencies: {
        name: string;
        version: string;
        advisories: { id: string }[];
      }[];
    };
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000",
    );
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expect(body).toMatchObject({
      status: "complete",
      dependencies: [
        {
          name: "requests",
          version: "2.31.0",
          advisories: [
            {
              id: "PYSEC-2024-1",
              aliases: ["CVE-2024-12345"],
              severities: [{ type: "CVSS_V3", score: "7.5" }],
              affected: [
                {
                  package: "requests",
                  ranges: [
                    { events: [{ introduced: "0" }, { fixed: "2.32.0" }] },
                  ],
                },
              ],
              references: ["https://example.org/advisory"],
            },
          ],
        },
      ],
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const queryBody = JSON.parse(String(fetchMock.mock.calls[0][1]?.body));
    expect(queryBody).toEqual({
      queries: [
        { package: { name: "requests", ecosystem: "PyPI" }, version: "2.31.0" },
      ],
    });
    expect(
      fetchMock.mock.calls.every(([url]) =>
        String(url).startsWith("https://api.osv.dev/"),
      ),
    ).toBe(true);
    expect(environment.RATE_LIMITER.limit).toHaveBeenCalledWith({
      key: "203.0.113.8",
    });
  });

  it("returns a successful empty result when the batch query has no advisories", async () => {
    const fetchMock = vi.fn(async () =>
      Response.json({ results: [{ vulns: [] }] }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      status: "complete",
      dependencies: [
        {
          name: "requests",
          version: "2.31.0",
          status: "complete",
          advisories: [],
        },
      ],
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("retrieves and returns multiple advisory details", async () => {
    const ids = ["PYSEC-2024-1", "PYSEC-2024-2"];
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "https://api.osv.dev/v1/querybatch")
        return Response.json({
          results: [{ vulns: ids.map((id) => ({ id })) }],
        });
      const id = url.split("/").at(-1);
      if (id && ids.includes(id))
        return Response.json({ id, aliases: [], affected: [], references: [] });
      throw new Error("Unapproved upstream URL was requested.");
    });
    vi.stubGlobal("fetch", fetchMock);
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    const body = (await response.json()) as {
      dependencies: { advisories: { id: string }[] }[];
    };
    expect(response.status).toBe(200);
    expect(body.dependencies[0].advisories.map((item) => item.id)).toEqual(ids);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("marks paginated results partial and does not misreport them as clean", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          results: [{ vulns: [], next_page_token: "more-results" }],
        }),
      ),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(await response.json()).toMatchObject({
      status: "partial",
      dependencies: [{ status: "partial", advisories: [] }],
    });
  });

  it("returns an explicit failure for malformed upstream response", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ results: [] })),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("upstream_invalid");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.querybatch",
      error_category: "invalid_response",
      upstream_status: 200,
    });
  });

  it("classifies a malformed vulns field as an invalid batch response", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({ results: [{ vulns: "not-an-array" }] }),
      ),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("upstream_invalid");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.querybatch",
      error_category: "invalid_response",
      upstream_status: 200,
    });
  });

  it("classifies a batch network exception and logs only safe metadata", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("private network and request diagnostic");
      }),
    );
    const privatePackageName = "private-manifest-sentinel";
    const response = await worker.fetch(
      request(
        JSON.stringify({
          dependencies: [{ name: privatePackageName, version: "1.2.3" }],
        }),
        { contentType: "application/json" },
      ),
      environment,
    );
    const publicBody = await response.text();
    expect(response.status).toBe(502);
    expect(publicBody).not.toContain("private network and request diagnostic");
    expect(publicBody).not.toContain(privatePackageName);
    expect(log).toHaveBeenCalledTimes(1);
    const logLine = String(log.mock.calls[0][0]);
    const diagnostic = JSON.parse(logLine) as Record<string, unknown>;
    expect(diagnostic).toMatchObject({
      event: "osv_upstream_failure",
      stage: "osv.querybatch",
      error_category: "network_exception",
      exception_name: "TypeError",
    });
    expect(typeof diagnostic.timestamp).toBe("string");
    expect(Date.parse(diagnostic.timestamp as string)).not.toBeNaN();
    expect(logLine).not.toContain("private network and request diagnostic");
    expect(logLine).not.toContain(privatePackageName);
  });

  it("logs a validated redirect hostname without following or exposing its URL", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(null, {
          status: 302,
          headers: {
            Location:
              "https://redirect.example/private/path?token=private-redirect-token",
          },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    const line = String(log.mock.calls[0][0]);
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("upstream_unavailable");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][1]?.redirect).toBe("manual");
    expect(JSON.parse(line)).toMatchObject({
      event: "osv_upstream_failure",
      stage: "osv.querybatch",
      error_category: "redirect",
      upstream_status: 302,
      redirect_hostname: "redirect.example",
    });
    expect(line).not.toContain("/private/path");
    expect(line).not.toContain("private-redirect-token");
  });

  it.each([
    ["ECONNRESET", "connection_reset"],
    ["ENOTFOUND", "dns_lookup_failed"],
    ["CERT_HAS_EXPIRED", "tls_certificate_error"],
  ])(
    "extracts allowlisted cause code %s without logging error text",
    async (code, category) => {
      const log = vi
        .spyOn(console, "error")
        .mockImplementation(() => undefined);
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => {
          throw new TypeError("private request and network details", {
            cause: Object.assign(new Error("private cause detail"), { code }),
          });
        }),
      );
      const response = await worker.fetch(
        request(JSON.stringify(validDependency), {
          contentType: "application/json",
        }),
        environment,
      );
      const line = String(log.mock.calls[0][0]);
      expect(response.status).toBe(502);
      expect(JSON.parse(line)).toMatchObject({
        exception_name: "TypeError",
        network_error_code: code,
        network_error_category: category,
      });
      expect(line).not.toContain("private request and network details");
      expect(line).not.toContain("private cause detail");
    },
  );

  it("omits unrecognized network cause codes from diagnostics", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("private fetch detail", {
          cause: Object.assign(new Error("private cause detail"), {
            code: "SECRET_INTERNAL_CODE",
          }),
        });
      }),
    );
    await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    const line = String(log.mock.calls[0][0]);
    expect(line).not.toContain("SECRET_INTERNAL_CODE");
    expect(line).not.toContain("private fetch detail");
    expect(line).not.toContain("private cause detail");
  });

  it.each([403, 500, 503])(
    "records an upstream HTTP %i status without exposing its body",
    async (status) => {
      const log = vi
        .spyOn(console, "error")
        .mockImplementation(() => undefined);
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => new Response("sensitive upstream body", { status })),
      );
      const response = await worker.fetch(
        request(JSON.stringify(validDependency), {
          contentType: "application/json",
        }),
        environment,
      );
      expect(response.status).toBe(502);
      expect(await response.text()).not.toContain("sensitive upstream body");
      const line = String(log.mock.calls[0][0]);
      expect(JSON.parse(line)).toMatchObject({
        stage: "osv.querybatch",
        error_category: "http_error",
        upstream_status: status,
      });
      expect(line).not.toContain("sensitive upstream body");
    },
  );

  it("records HTTP 429 distinctly", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("", { status: 429 })),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(429);
    expect(await errorCode(response)).toBe("upstream_rate_limited");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.querybatch",
      error_category: "http_429",
      upstream_status: 429,
    });
  });

  it("records timeout classification and exception name", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new DOMException("request aborted", "AbortError");
      }),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(504);
    expect(await errorCode(response)).toBe("upstream_timeout");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.querybatch",
      error_category: "timeout",
      exception_name: "AbortError",
    });
  });

  it("classifies malformed JSON and records the successful HTTP status", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("{")),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("upstream_invalid");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.querybatch",
      error_category: "malformed_json",
      upstream_status: 200,
    });
  });

  it("classifies an oversized upstream batch response", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("x".repeat(512_001))),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("upstream_invalid");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.querybatch",
      error_category: "response_too_large",
      upstream_status: 200,
    });
  });

  it("classifies advisory-detail retrieval failures at the detail stage", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input) === "https://api.osv.dev/v1/querybatch")
          return Response.json({
            results: [{ vulns: [{ id: "PYSEC-2024-1" }] }],
          });
        return new Response("sensitive detail body", { status: 503 });
      }),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    expect(await response.text()).not.toContain("sensitive detail body");
    expect(JSON.parse(String(log.mock.calls[0][0]))).toMatchObject({
      stage: "osv.advisory",
      error_category: "http_error",
      upstream_status: 503,
    });
  });

  it("distinguishes upstream rate limiting, service failure and timeout", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("", { status: 429 })),
    );
    const limited = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(limited.status).toBe(429);
    expect(await errorCode(limited)).toBe("upstream_rate_limited");

    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("", { status: 503 })),
    );
    const unavailable = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(unavailable.status).toBe(502);

    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new DOMException("Aborted", "AbortError");
      }),
    );
    const timeout = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(timeout.status).toBe(504);
    expect(await errorCode(timeout)).toBe("upstream_timeout");
  });

  it("classifies transport failures separately from malformed upstream JSON", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("private network diagnostic");
      }),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    const body = (await response.json()) as {
      error: { code: string; message: string };
    };
    expect(body.error.code).toBe("upstream_unavailable");
    expect(body.error.message).not.toContain("private network diagnostic");
  });

  it("classifies advisory-detail transport failures as upstream unavailable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input) === "https://api.osv.dev/v1/querybatch")
          return Response.json({
            results: [{ vulns: [{ id: "PYSEC-2024-1" }] }],
          });
        throw new TypeError("private network diagnostic");
      }),
    );
    const response = await worker.fetch(
      request(JSON.stringify(validDependency), {
        contentType: "application/json",
      }),
      environment,
    );
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("upstream_unavailable");
  });

  it("rejects unknown API paths and applies security headers to static assets", async () => {
    environment.ASSETS.fetch.mockResolvedValueOnce(
      new Response("asset", {
        headers: { "Strict-Transport-Security": "max-age=0" },
      }),
    );
    const missing = await worker.fetch(
      new Request("https://demo.example/api/not-a-route"),
      environment,
    );
    expect(missing.status).toBe(404);
    const apiRoot = await worker.fetch(
      new Request("https://demo.example/api"),
      environment,
    );
    expect(apiRoot.status).toBe(404);
    const asset = await worker.fetch(
      new Request("https://demo.example/"),
      environment,
    );
    expect(asset.headers.get("Content-Security-Policy")).toContain(
      "default-src 'none'",
    );
    expect(asset.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000",
    );
    expect(asset.headers.get("X-Frame-Options")).toBe("DENY");
    expect(environment.ASSETS.fetch).toHaveBeenCalledTimes(1);
  });
});
