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
type OsvStage = "osv.querybatch" | "osv.advisory";
type OsvDiagnostic = {
  stage: OsvStage;
  error_category: string;
  upstream_status?: number;
  exception_name?: string;
  redirect_hostname?: string;
  network_error_code?: string;
  network_error_category?: string;
};

const MAX_BODY_BYTES = 8_192;
const MAX_RESPONSE_BYTES = 512_000;
const MAX_DEPENDENCIES = 25;
const MAX_DETAILS = 20;
const NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const VERSION_PATTERN =
  /^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:[-_.]?(?:alpha|a|beta|b|preview|pre|c|rc))[-_.]?[0-9]+)?(?:(?:[-_.]?post)[-_.]?[0-9]+)?(?:(?:[-_.]?dev)[-_.]?[0-9]+)?(?:\+[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*)?$/i;
const ADVISORY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SAFE_NETWORK_ERROR_CODES = {
  ENOTFOUND: "dns_lookup_failed",
  EAI_AGAIN: "dns_temporary_failure",
  ECONNREFUSED: "connection_refused",
  ECONNRESET: "connection_reset",
  ETIMEDOUT: "connection_timeout",
  UND_ERR_CONNECT_TIMEOUT: "connection_timeout",
  UND_ERR_HEADERS_TIMEOUT: "response_timeout",
  UND_ERR_SOCKET: "connection_failure",
  CERT_HAS_EXPIRED: "tls_certificate_error",
  DEPTH_ZERO_SELF_SIGNED_CERT: "tls_certificate_error",
  SELF_SIGNED_CERT_IN_CHAIN: "tls_certificate_error",
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: "tls_certificate_error",
  ERR_TLS_CERT_ALTNAME_INVALID: "tls_certificate_error",
  ERR_SSL_WRONG_VERSION_NUMBER: "tls_protocol_error",
} as const;
const BASE_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000",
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
    readonly diagnostic?: OsvDiagnostic,
  ) {
    super(message);
  }
}

function upstreamFailure(
  status: number,
  code: string,
  message: string,
  diagnostic: OsvDiagnostic,
): RequestError {
  return new RequestError(status, code, message, diagnostic);
}

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

function safeExceptionName(error: unknown): string {
  if (typeof error !== "object" || error === null) return "UnknownError";
  try {
    let current: object | null = error;
    for (let depth = 0; current && depth < 8; depth++) {
      const descriptor = Object.getOwnPropertyDescriptor(current, "name");
      if (
        descriptor &&
        "value" in descriptor &&
        typeof descriptor.value === "string" &&
        /^[A-Za-z][A-Za-z0-9]{0,63}$/.test(descriptor.value)
      ) {
        return descriptor.value;
      }
      current = Object.getPrototypeOf(current) as object | null;
    }
  } catch {
    return "UnknownError";
  }
  return "UnknownError";
}

function safeNetworkError(error: unknown): {
  network_error_code?: string;
  network_error_category?: string;
} {
  if (typeof error !== "object" || error === null) return {};
  try {
    let current: object | null = error;
    for (let depth = 0; current && depth < 4; depth++) {
      const codeDescriptor = Object.getOwnPropertyDescriptor(current, "code");
      if (codeDescriptor && "value" in codeDescriptor) {
        const code =
          codeDescriptor.value as keyof typeof SAFE_NETWORK_ERROR_CODES;
        if (
          typeof code === "string" &&
          Object.hasOwn(SAFE_NETWORK_ERROR_CODES, code)
        ) {
          return {
            network_error_code: code,
            network_error_category: SAFE_NETWORK_ERROR_CODES[code],
          };
        }
      }
      const causeDescriptor = Object.getOwnPropertyDescriptor(current, "cause");
      current =
        causeDescriptor &&
        "value" in causeDescriptor &&
        typeof causeDescriptor.value === "object" &&
        causeDescriptor.value !== null
          ? causeDescriptor.value
          : null;
    }
  } catch {
    return {};
  }
  return {};
}

function safeRedirectHostname(location: string | null): string | undefined {
  if (!location) return undefined;
  try {
    const destination = new URL(location, "https://api.osv.dev");
    const hostname = destination.hostname.toLowerCase();
    const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    if (
      destination.protocol !== "https:" ||
      destination.username ||
      destination.password ||
      hostname.length > 253 ||
      !new RegExp(`^${label}(?:\\.${label})*$`).test(hostname)
    ) {
      return undefined;
    }
    return hostname;
  } catch {
    return undefined;
  }
}

function logUpstreamFailure(diagnostic: OsvDiagnostic): void {
  console.error(
    JSON.stringify({
      event: "osv_upstream_failure",
      ...diagnostic,
      timestamp: new Date().toISOString(),
    }),
  );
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
  stage: OsvStage,
): Promise<unknown> {
  if (!response.body) {
    throw upstreamFailure(
      502,
      "upstream_invalid",
      "The advisory service returned an invalid response.",
      {
        stage,
        error_category: "invalid_response",
        upstream_status: response.status,
      },
    );
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // The size-limit classification is more useful than a cancellation error.
        }
        throw upstreamFailure(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
          {
            stage,
            error_category: "response_too_large",
            upstream_status: response.status,
          },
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
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
  } catch {
    throw upstreamFailure(
      502,
      "upstream_invalid",
      "The advisory service returned an invalid response.",
      {
        stage,
        error_category: "malformed_json",
        upstream_status: response.status,
      },
    );
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw upstreamFailure(
      502,
      "upstream_invalid",
      "The advisory service returned an invalid response.",
      {
        stage,
        error_category: "malformed_json",
        upstream_status: response.status,
      },
    );
  }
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

async function requestOsvJson(
  url: string,
  init: RequestInit,
  maxBytes: number,
  stage: OsvStage,
): Promise<{ payload: unknown; status: number }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    let response: Response;
    try {
      response = await fetch(url, {
        ...init,
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (error) {
      const timedOut = isAbortError(error);
      throw upstreamFailure(
        timedOut ? 504 : 502,
        timedOut ? "upstream_timeout" : "upstream_unavailable",
        timedOut
          ? "The advisory service timed out."
          : "The advisory service could not be reached.",
        {
          stage,
          error_category: timedOut ? "timeout" : "network_exception",
          exception_name: timedOut ? "AbortError" : safeExceptionName(error),
          ...safeNetworkError(error),
        },
      );
    }
    if (response.status >= 300 && response.status < 400)
      throw upstreamFailure(
        502,
        "upstream_unavailable",
        "The advisory service redirected the request.",
        {
          stage,
          error_category: "redirect",
          upstream_status: response.status,
          redirect_hostname: safeRedirectHostname(
            response.headers.get("Location"),
          ),
        },
      );
    if (response.status === 429)
      throw upstreamFailure(
        429,
        "upstream_rate_limited",
        "OSV is rate-limiting requests.",
        {
          stage,
          error_category: "http_429",
          upstream_status: response.status,
        },
      );
    if (!response.ok)
      throw upstreamFailure(
        502,
        "upstream_unavailable",
        "The advisory service could not complete the request.",
        {
          stage,
          error_category: "http_error",
          upstream_status: response.status,
        },
      );
    try {
      return {
        payload: await readUpstreamJson(response, maxBytes, stage),
        status: response.status,
      };
    } catch (error) {
      if (error instanceof RequestError) throw error;
      const timedOut = isAbortError(error);
      throw upstreamFailure(
        timedOut ? 504 : 502,
        timedOut ? "upstream_timeout" : "upstream_unavailable",
        timedOut
          ? "The advisory service timed out."
          : "The advisory service response could not be read.",
        {
          stage,
          error_category: timedOut ? "timeout" : "response_read_exception",
          upstream_status: response.status,
          exception_name: safeExceptionName(error),
        },
      );
    }
  } finally {
    clearTimeout(timeout);
  }
}

async function queryOsv(
  dependencies: Dependency[],
): Promise<{ payload: unknown; status: number }> {
  return requestOsvJson(
    "https://api.osv.dev/v1/querybatch",
    {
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
    },
    MAX_RESPONSE_BYTES,
    "osv.querybatch",
  );
}

async function queryAdvisory(id: string): Promise<OsvAdvisory> {
  const { payload, status } = await requestOsvJson(
    `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
    { method: "GET", headers: { Accept: "application/json" } },
    64_000,
    "osv.advisory",
  );
  try {
    return parseAdvisory(payload);
  } catch {
    throw upstreamFailure(
      502,
      "upstream_invalid",
      "The advisory service returned an invalid response.",
      {
        stage: "osv.advisory",
        error_category: "invalid_response",
        upstream_status: status,
      },
    );
  }
}

async function handleAdvisories(
  request: Request,
  env: Environment,
): Promise<Response> {
  let activeStage: OsvStage = "osv.querybatch";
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
    let upstreamStatus: number;
    try {
      const result = await queryOsv(dependencies);
      upstream = result.payload;
      upstreamStatus = result.status;
    } catch (error) {
      if (error instanceof RequestError) throw error;
      throw upstreamFailure(
        502,
        "upstream_invalid",
        "The advisory service returned an invalid response.",
        {
          stage: "osv.querybatch",
          error_category: "invalid_response",
          exception_name: safeExceptionName(error),
        },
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
      throw upstreamFailure(
        502,
        "upstream_invalid",
        "The advisory service returned an invalid response.",
        {
          stage: "osv.querybatch",
          error_category: "invalid_response",
          upstream_status: upstreamStatus,
        },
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
        throw upstreamFailure(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
          {
            stage: "osv.querybatch",
            error_category: "invalid_response",
            upstream_status: upstreamStatus,
          },
        );
      }
      const resultRecord = result as Record<string, unknown>;
      if (
        resultRecord.next_page_token !== undefined &&
        typeof resultRecord.next_page_token !== "string"
      ) {
        throw upstreamFailure(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
          {
            stage: "osv.querybatch",
            error_category: "invalid_response",
            upstream_status: upstreamStatus,
          },
        );
      }
      if (resultRecord.next_page_token !== undefined) hasMore = true;
      const vulns = resultRecord.vulns;
      if (vulns === undefined) {
        idsPerDependency.push([]);
        continue;
      }
      if (!Array.isArray(vulns)) {
        throw upstreamFailure(
          502,
          "upstream_invalid",
          "The advisory service returned an invalid response.",
          {
            stage: "osv.querybatch",
            error_category: "invalid_response",
            upstream_status: upstreamStatus,
          },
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
          throw upstreamFailure(
            502,
            "upstream_invalid",
            "The advisory service returned an invalid response.",
            {
              stage: "osv.querybatch",
              error_category: "invalid_response",
              upstream_status: upstreamStatus,
            },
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
    activeStage = "osv.advisory";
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
      if (error.diagnostic) logUpstreamFailure(error.diagnostic);
      return jsonResponse(
        { error: { code: error.code, message: error.message } },
        error.status,
      );
    }
    if (error instanceof DOMException && error.name === "AbortError") {
      logUpstreamFailure({
        stage: activeStage,
        error_category: "timeout",
        exception_name: error.name,
      });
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
