export const MAX_REPORT_BYTES = 2_000_000;
export const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unassessed",
] as const;
export type ReportSeverity = (typeof SEVERITIES)[number];

// oxlint-disable-next-line no-control-regex -- Reject control characters in imported paths.
const CONTROL_CHARACTER = new RegExp("[\\u0000-\\u001f\\u007f]");

export type ImportedFinding = {
  finding_id: string;
  title: string;
  severity: ReportSeverity;
  category: string;
  summary_en: string;
  summary_bn: string;
  safe_evidence: string;
  impact_en: string;
  impact_bn: string;
  remediation_en: string;
  remediation_bn: string;
  references: string[];
  location: string | null;
};

export type ImportedReport = {
  source: "BanglaSecure JSON 1.0" | "SARIF 2.1.0";
  findings: ImportedFinding[];
};

const REQUIRED_TEXT_FIELDS = [
  "finding_id",
  "title",
  "category",
  "summary_en",
  "summary_bn",
  "safe_evidence",
  "impact_en",
  "impact_bn",
  "remediation_en",
  "remediation_bn",
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSeverity(value: unknown): value is ReportSeverity {
  return (
    typeof value === "string" &&
    SEVERITIES.some((severity) => severity === value)
  );
}

function validateFinding(value: unknown): ImportedFinding {
  if (!isRecord(value)) throw new Error("A finding must be an object.");
  for (const field of REQUIRED_TEXT_FIELDS) {
    if (typeof value[field] !== "string" || value[field].length > 20_000) {
      throw new Error(`Finding field "${field}" is missing or invalid.`);
    }
  }
  if (!isSeverity(value.severity))
    throw new Error("Finding has an unsupported severity.");
  if (
    !Array.isArray(value.references) ||
    value.references.length > 100 ||
    value.references.some(
      (reference) =>
        typeof reference !== "string" ||
        reference.length > 2_000 ||
        !/^https?:\/\//i.test(reference),
    )
  ) {
    throw new Error("Finding references are invalid.");
  }
  if (
    value.location !== null &&
    (typeof value.location !== "string" || value.location.length > 4_096)
  ) {
    throw new Error("Finding location is invalid.");
  }
  return {
    finding_id: value.finding_id as string,
    title: value.title as string,
    severity: value.severity,
    category: value.category as string,
    summary_en: value.summary_en as string,
    summary_bn: value.summary_bn as string,
    safe_evidence: value.safe_evidence as string,
    impact_en: value.impact_en as string,
    impact_bn: value.impact_bn as string,
    remediation_en: value.remediation_en as string,
    remediation_bn: value.remediation_bn as string,
    references: value.references as string[],
    location: value.location as string | null,
  };
}

function parseBanglaSecureJson(
  document: Record<string, unknown>,
): ImportedReport {
  if (
    document.schema_version !== "1.0" ||
    document.tool !== "BanglaSecure Baseline" ||
    document.format !== "banglasecure-json" ||
    !Array.isArray(document.findings) ||
    document.findings.length > 10_000
  ) {
    throw new Error("Unsupported BanglaSecure JSON report schema.");
  }
  return {
    source: "BanglaSecure JSON 1.0",
    findings: document.findings.map(validateFinding),
  };
}

function parseSarif(document: Record<string, unknown>): ImportedReport {
  if (
    document.version !== "2.1.0" ||
    !Array.isArray(document.runs) ||
    document.runs.length < 1 ||
    document.runs.length > 50
  ) {
    throw new Error("Unsupported SARIF report version or structure.");
  }
  const findings: ImportedFinding[] = [];
  for (const run of document.runs) {
    if (!isRecord(run) || !isRecord(run.tool) || !isRecord(run.tool.driver)) {
      throw new Error("SARIF run is malformed.");
    }
    if (
      run.tool.driver.name !== "BanglaSecure Baseline" ||
      !Array.isArray(run.results)
    ) {
      throw new Error(
        "SARIF file was not produced by the BanglaSecure Baseline serializer.",
      );
    }
    if (run.results.length > 10_000)
      throw new Error("SARIF has too many results.");
    for (const result of run.results) {
      if (!isRecord(result) || !isRecord(result.properties)) {
        throw new Error(
          "SARIF result is missing BanglaSecure finding properties.",
        );
      }
      const properties = result.properties;
      findings.push(
        validateFinding({
          finding_id: properties.finding_id,
          title: properties.title,
          severity: properties.severity,
          category: properties.category,
          summary_en: properties.summary_en,
          summary_bn: properties.summary_bn,
          safe_evidence: properties.safe_evidence,
          impact_en: properties.impact_en,
          impact_bn: properties.impact_bn,
          remediation_en: properties.remediation_en,
          remediation_bn: properties.remediation_bn,
          references: properties.references,
          location: properties.location ?? null,
        }),
      );
    }
  }
  return { source: "SARIF 2.1.0", findings };
}

export function parseImportedReport(text: string): ImportedReport {
  if (new TextEncoder().encode(text).byteLength > MAX_REPORT_BYTES) {
    throw new Error("Report exceeds the 2 MiB limit.");
  }
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch {
    throw new Error("The selected file is not valid JSON.");
  }
  if (!isRecord(document))
    throw new Error("Report root must be a JSON object.");
  if (document.format === "banglasecure-json")
    return parseBanglaSecureJson(document);
  if (document.version === "2.1.0") return parseSarif(document);
  throw new Error(
    "Unsupported report format. Import BanglaSecure JSON 1.0 or SARIF 2.1.0.",
  );
}

export function isSafeRelativeLocation(location: string | null): boolean {
  if (!location || CONTROL_CHARACTER.test(location)) return false;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(location)) return false;
  const path = location.replace(/:[1-9]\d*$/, "").replace(/\\/g, "/");
  return (
    path.length > 0 &&
    !path.startsWith("/") &&
    !/^[A-Za-z]:/.test(path) &&
    !path.includes(":") &&
    !path.split("/").some((part) => part === ".." || part === ".")
  );
}
