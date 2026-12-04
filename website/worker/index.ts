interface Environment {
  ASSETS: { fetch(request: Request): Promise<Response> };
  RATE_LIMITER: {
    limit(options: { key: string }): Promise<{ success: boolean }>;
  };
}

type Dependency = { name: string; version: string };
type OsvAdvisory = {
  id: string;
  aliases: string[];
  summary: string | null;
  published: string | null;
  modified: string | null;
  severities: { type: string; score: string }[];
  affected: {
    package: string;
    ranges: { type: string; events: Record<string, string>[] }[];
  }[];
  references: string[];
};

const MAX_BODY_BYTES = 8_192;
const MAX_RESPONSE_BYTES = 512_000;
const MAX_DEPENDENCIES = 25;
const MAX_DETAILS = 20;
const NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const VERSION_PATTERN =
  /^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:[-_.]?(?:alpha|a|beta|b|preview|pre|c|rc))[-_.]?[0-9]+)?(?:(?:[-_.]?post)[-_.]?[0-9]+)?(?:(?:[-_.]?dev)[-_.]?[0-9]+)?(?:\+[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*)?$/i;
const ADVISORY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const BASE_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
};

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...BASE_HEADERS,
      "Cache-Control": "no-store",
      "Content-Type": "application/json; charset=utf-8",
    },
  });
}

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(BASE_HEADERS))
    headers.set(name, value);
  return new Response(response.body, { status: response.status, headers });
}

async function readBoundedBody(request: Request): Promise<string> {
  const declaredLength = Number(request.headers.get("Content-Length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
    throw new RequestError(
      413,
      "request_too_large",
      "Request body exceeds 8 KiB.",
    );
  }
  if (!request.body)
    throw new RequestError(
      400,
      "invalid_json",
      "A JSON request body is required.",
    );
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        throw new RequestError(
          413,
          "request_too_large",
          "Request body exceeds 8 KiB.",
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(merged);
}

class RequestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

function validateBody(value: unknown): Dependency[] {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value).length !== 1 ||
    !Array.isArray((value as { dependencies?: unknown }).dependencies)
  ) {
    throw new RequestError(
      400,
      "invalid_request",
      "Request must contain only a dependencies array.",
    );
  }
  const dependencies = (value as { dependencies: unknown[] }).dependencies;
  if (dependencies.length < 1 || dependencies.length > MAX_DEPENDENCIES) {
    throw new RequestError(
      400,
      "invalid_request",
      `Submit between 1 and ${MAX_DEPENDENCIES} pinned dependencies.`,
    );
  }
  const normalized: Dependency[] = [];
  const seen = new Set<string>();
  for (const entry of dependencies) {
    if (
      typeof entry !== "object" ||
      entry === null ||
      Array.isArray(entry) ||
      Object.keys(entry).length !== 2 ||
      typeof (entry as { name?: unknown }).name !== "string" ||
      typeof (entry as { version?: unknown }).version !== "string"
    ) {
      throw new RequestError(
        400,
        "invalid_request",
        "Each dependency needs a name and version.",
      );
    }
    const raw = entry as Dependency;
    if (!NAME_PATTERN.test(raw.name) || !VERSION_PATTERN.test(raw.version)) {
      throw new RequestError(
        400,
        "invalid_request",
        "A package name or version is invalid.",
      );
    }
    const name = raw.name.toLowerCase().replace(/[-_.]+/g, "-");
    if (name.endsWith("-"))
      throw new RequestError(
        400,
        "invalid_request",
        "A package name or version is invalid.",
      );
    if (seen.has(name))
      throw new RequestError(
        400,
        "invalid_request",
        "Duplicate package names are not allowed.",
      );
    seen.add(name);
    normalized.push({ name, version: raw.version });
  }
  return normalized;
}

async function readUpstreamJson(
  response: Response,
  maxBytes: number,
): Promise<unknown> {
  if (!response.body) throw new Error("empty_response");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("response_too_large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(merged),
  ) as unknown;
}

function safeText(value: unknown, maxLength: number): string | null {
  return typeof value === "string" && value.length <= maxLength ? value : null;
}

function safeTimestamp(value: unknown): string | null {
  return typeof value === "string" && Number.isFinite(Date.parse(value))
    ? value
    : null;
}

function parseAdvisory(value: unknown): OsvAdvisory {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    typeof (value as { id?: unknown }).id !== "string" ||
    !ADVISORY_ID_PATTERN.test((value as { id: string }).id)
  ) {
    throw new Error("invalid_advisory");
  }
  const record = value as Record<string, unknown>;
  if (record.aliases !== undefined && !Array.isArray(record.aliases))
    throw new Error("invalid_advisory");
  if (record.severity !== undefined && !Array.isArray(record.severity))
    throw new Error("invalid_advisory");
  if (record.affected !== undefined && !Array.isArray(record.affected))
    throw new Error("invalid_advisory");
  if (record.references !== undefined && !Array.isArray(record.references))
    throw new Error("invalid_advisory");
  const aliases = Array.isArray(record.aliases)
    ? record.aliases
        .filter(
          (alias): alias is string =>
            typeof alias === "string" && ADVISORY_ID_PATTERN.test(alias),
        )
        .slice(0, 30)
    : [];
  const severities: OsvAdvisory["severities"] = [];
  if (Array.isArray(record.severity)) {
    for (const item of record.severity) {
      if (
        typeof item === "object" &&
        item !== null &&
        !Array.isArray(item) &&
        typeof (item as { type?: unknown }).type === "string" &&
        typeof (item as { score?: unknown }).score === "string"
      ) {
        severities.push({
          type: (item as { type: string }).type.slice(0, 80),
          score: (item as { score: string }).score.slice(0, 200),
        });
      }
    }
  }
  const affected: OsvAdvisory["affected"] = [];
  if (Array.isArray(record.affected)) {
    for (const item of record.affected.slice(0, 50)) {
      if (typeof item !== "object" || item === null || Array.isArray(item))
        continue;
      const affectedRecord = item as Record<string, unknown>;
      const pkg = affectedRecord.package;
      const pkgName =
        typeof pkg === "object" && pkg !== null && !Array.isArray(pkg)
          ? safeText((pkg as { name?: unknown }).name, 200)
          : null;
      if (!pkgName) continue;
      const ranges: OsvAdvisory["affected"][number]["ranges"] = [];
      if (Array.isArray(affectedRecord.ranges)) {
        for (const range of affectedRecord.ranges.slice(0, 20)) {
          if (
            typeof range === "object" &&
            range !== null &&
            !Array.isArray(range) &&
            typeof (range as { type?: unknown }).type === "string" &&
            Array.isArray((range as { events?: unknown }).events)
          ) {
            const safeEvents: Record<string, string>[] = [];
            for (const event of (range as { events: unknown[] }).events.slice(
              0,
              100,
            )) {
              if (
                typeof event !== "object" ||
                event === null ||
                Array.isArray(event)
              )
                continue;
              const eventRecord = event as Record<string, unknown>;
              const safeEvent: Record<string, string> = {};
              for (const key of [
                "introduced",
                "fixed",
                "last_affected",
                "limit",
              ]) {
                if (
                  typeof eventRecord[key] === "string" &&
                  eventRecord[key].length <= 128 &&
                  /^[A-Za-z0-9.*+!_-]*$/.test(eventRecord[key] as string)
                ) {
                  safeEvent[key] = eventRecord[key] as string;
                }
              }
              if (Object.keys(safeEvent).length) safeEvents.push(safeEvent);
            }
            ranges.push({
              type: (range as { type: string }).type.slice(0, 40),
              events: safeEvents,
            });
          }
        }
      }
      affected.push({ package: pkgName, ranges });
    }
  }
  const references = Array.isArray(record.references)
    ? record.references
        .map((item) =>
          typeof item === "object" && item !== null
            ? safeText((item as { url?: unknown }).url, 2_000)
            : null,
        )
        .filter(
          (url): url is string => url !== null && /^https?:\/\//i.test(url),
        )
        .slice(0, 30)
    : [];
  return {
    id: String(record.id),
    aliases,
    summary: safeText(record.summary, 4_000),
    published: safeTimestamp(record.published),
    modified: safeTimestamp(record.modified),
    severities,
    affected,
    references,
  };
}

async function queryOsv(dependencies: Dependency[]): Promise<unknown> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    let response: Response;
    try {
      response = await fetch("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          queries: dependencies.map(({ name, version }) => ({
            package: { name, ecosystem: "PyPI" },
            version,
          })),
        }),
        redirect: "error",
        signal: controller.signal,
      });
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError")
        throw error;
      throw new RequestError(
        502,
        "upstream_unavailable",
        "The advisory service could not be reached.",
      );
    }
    if (response.status === 429)
      throw new RequestError(
        429,
        "upstream_rate_limited",
        "OSV is rate-limiting requests.",
      );
    if (!response.ok)
      throw new RequestError(
        502,
        "upstream_unavailable",
        "The advisory service could not complete the request.",
      );
    try {
      return await readUpstreamJson(response, MAX_RESPONSE_BYTES);
    } catch (error) {
      if (error instanceof RequestError) throw error;
      if (error instanceof DOMException && error.name === "AbortError")
        throw error;
      throw new RequestError(
        502,
        "upstream_invalid",
        "The advisory service returned an invalid response.",
      );
    }
  } finally {
    clearTimeout(timeout);
  }
}

async function queryAdvisory(id: string): Promise<OsvAdvisory> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    let response: Response;
    try {
      response = await fetch(
        `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
        {
          method: "GET",
          headers: { Accept: "application/json" },
          redirect: "error",
          signal: controller.signal,
        },
      );
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError")
        throw error;
      throw new RequestError(
        502,
        "upstream_unavailable",
        "The advisory service could not be reached.",
      );
    }
    if (response.status === 429)
      throw new RequestError(
        429,
        "upstream_rate_limited",
        "OSV is rate-limiting requests.",
      );
    if (!response.ok)
      throw new RequestError(
        502,
        "upstream_unavailable",
        "The advisory service could not complete the request.",
      );
    try {
      return parseAdvisory(await readUpstreamJson(response, 64_000));
    } catch (error) {
      if (error instanceof RequestError) throw error;
      if (error instanceof DOMException && error.name === "AbortError")
        throw error;
      throw new RequestError(
        502,
        "upstream_invalid",
        "The advisory service returned an invalid response.",
      );
    }
  } finally {
    clearTimeout(timeout);
  }
}

async function handleAdvisories(
  request: Request,
  env: Environment,
): Promise<Response> {
  try {
    let rateLimit: { success: boolean };
    try {
      rateLimit = await env.RATE_LIMITER.limit({
        key: request.headers.get("CF-Connecting-IP") ?? "unknown-client",
      });
    } catch {
      return jsonResponse(
        {
          error: {
            code: "rate_limit_unavailable",
            message: "The request safety limit could not be checked.",
          },
        },
        503,
      );
    }
    if (!rateLimit.success) {
      return jsonResponse(
        {
          error: {
            code: "rate_limited",
            message: "Too many advisory checks; wait before retrying.",
          },
        },
        429,
      );
    }
    if (request.method !== "POST") {
      return jsonResponse(
        {
          error: {
            code: "method_not_allowed",
            message: "Use POST for this endpoint.",
          },
        },
        405,
      );
    }
    if (
      request.headers
        .get("Content-Type")
        ?.split(";", 1)[0]
        .trim()
        .toLowerCase() !== "application/json"
    ) {
      return jsonResponse(
        {
          error: {
            code: "unsupported_media_type",
            message: "Content-Type must be application/json.",
          },
        },
        415,
      );
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readBoundedBody(request)) as unknown;
    } catch (error) {
      if (error instanceof RequestError) throw error;
      return jsonResponse(
        {
          error: {
            code: "invalid_json",
            message: "Request body must be valid UTF-8 JSON.",
          },
        },
        400,
      );
    }
    const dependencies = validateBody(parsed);
    let upstream: unknown;
    try {
      upstream = await queryOsv(dependencies);
    } catch (error) {
      if (error instanceof RequestError) throw error;
      if (error instanceof DOMException && error.name === "AbortError") {
        throw new RequestError(
          504,
          "upstream_timeout",
          "The advisory service timed out.",
        );
      }
      throw new RequestError(
        502,
        "upstream_invalid",
        "The advisory service returned an invalid response.",
      );
    }
    if (
      typeof upstream !== "object" ||
      upstream === null ||
      Array.isArray(upstream) ||
      !Array.isArray((upstream as { results?: unknown }).results) ||
      (upstream as { results: unknown[] }).results.length !==
        dependencies.length
    ) {
      throw new RequestError(
        502,
        "upstream_invalid",
        "The advisory service returned an invalid response.",
      );
    }

    const results = (upstream as { results: unknown[] }).results;
    const idsPerDependency: string[][] = [];
    let hasMore = false;
    for (const result of results) {
      if (
        typeof result !== "object" ||
        result === null ||
        Array.isArray(result)
      ) {
        throw new RequestError(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
        );
      }
      const resultRecord = result as Record<string, unknown>;
      if (
        resultRecord.next_page_token !== undefined &&
        typeof resultRecord.next_page_token !== "string"
      ) {
        throw new RequestError(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
        );
      }
      if (resultRecord.next_page_token !== undefined) hasMore = true;
      const vulns = resultRecord.vulns;
      if (vulns === undefined) {
        idsPerDependency.push([]);
        continue;
      }
      if (!Array.isArray(vulns)) {
        throw new RequestError(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
        );
      }
      const ids = vulns.map((item) => {
        if (
          typeof item !== "object" ||
          item === null ||
          Array.isArray(item) ||
          typeof (item as { id?: unknown }).id !== "string" ||
          !ADVISORY_ID_PATTERN.test((item as { id: string }).id)
        ) {
          throw new RequestError(
            502,
            "upstream_invalid",
            "The advisory service returned an invalid response.",
          );
        }
        return (item as { id: string }).id;
      });
      idsPerDependency.push(ids);
    }

    const allIds = [...new Set(idsPerDependency.flat())];
    const selectedIds = allIds.slice(0, MAX_DETAILS);
    if (allIds.length > MAX_DETAILS) hasMore = true;
    const details = new Map<string, OsvAdvisory>();
    for (let start = 0; start < selectedIds.length; start += 10) {
      const batch = selectedIds.slice(start, start + 10);
      const fetched = await Promise.all(
        batch.map(async (id) => [id, await queryAdvisory(id)] as const),
      );
      for (const [id, advisory] of fetched) details.set(id, advisory);
    }

    return jsonResponse(
      {
        status: hasMore ? "partial" : "complete",
        dependencies: dependencies.map((dependency, index) => ({
          ...dependency,
          status:
            (results[index] as Record<string, unknown>).next_page_token ||
            idsPerDependency[index].some((id) => !details.has(id))
              ? "partial"
              : "complete",
          advisories: idsPerDependency[index]
            .filter((id) => details.has(id))
            .map((id) => details.get(id)),
        })),
      },
      200,
    );
  } catch (error) {
    if (error instanceof RequestError) {
      return jsonResponse(
        { error: { code: error.code, message: error.message } },
        error.status,
      );
    }
    if (error instanceof DOMException && error.name === "AbortError") {
      return jsonResponse(
        {
          error: {
            code: "upstream_timeout",
            message: "The advisory service timed out.",
          },
        },
        504,
      );
    }
    return jsonResponse(
      {
        error: {
          code: "internal_error",
          message: "The advisory check could not be completed.",
        },
      },
      502,
    );
  }
}

export default {
  async fetch(request: Request, env: Environment): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/api/dependency-advisories")
      return handleAdvisories(request, env);
    if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
      return jsonResponse(
        { error: { code: "not_found", message: "API route not found." } },
        404,
      );
    }
    const asset = await env.ASSETS.fetch(request);
    return withSecurityHeaders(asset);
  },
};
