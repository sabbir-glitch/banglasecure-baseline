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
    const body = await response.json();
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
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
    expect(asset.headers.get("X-Frame-Options")).toBe("DENY");
    expect(environment.ASSETS.fetch).toHaveBeenCalledTimes(1);
  });
});
