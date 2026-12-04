import { describe, expect, it } from "vitest";
import {
  isSafeRelativeLocation,
  parseImportedReport,
} from "../../src/lib/reports";

const finding = {
  finding_id: "TEST-001",
  title: "A plain text title",
  severity: "unassessed",
  category: "secret",
  summary_en: "Summary",
  summary_bn: "সারাংশ",
  safe_evidence: "A redacted example",
  impact_en: "Impact",
  impact_bn: "প্রভাব",
  remediation_en: "Remediation",
  remediation_bn: "প্রতিকার",
  references: ["https://example.org/advisory"],
  location: "src/app.py:4",
};

describe("local report parser", () => {
  it("accepts the exact BanglaSecure JSON 1.0 envelope", () => {
    const report = parseImportedReport(
      JSON.stringify({
        schema_version: "1.0",
        tool: "BanglaSecure Baseline",
        format: "banglasecure-json",
        findings: [finding],
      }),
    );
    expect(report.source).toBe("BanglaSecure JSON 1.0");
    expect(report.findings[0].severity).toBe("unassessed");
    expect(report.findings[0].summary_bn).toBe("সারাংশ");
  });

  it("accepts SARIF 2.1.0 output carrying the CLI finding properties", () => {
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "BanglaSecure Baseline", rules: [] } },
          results: [{ ruleId: finding.finding_id, properties: finding }],
        },
      ],
    };
    expect(parseImportedReport(JSON.stringify(sarif))).toMatchObject({
      source: "SARIF 2.1.0",
      findings: [{ finding_id: "TEST-001", severity: "unassessed" }],
    });
  });

  it.each(["{", "[]", '{"format":"other"}', '{"format":"banglasecure-json"}'])(
    "rejects malformed or unsupported reports %s",
    (input) => {
      expect(() => parseImportedReport(input)).toThrow();
    },
  );

  it("rejects invalid severity, unsafe reference and oversized report", () => {
    const invalid = { ...finding, severity: "urgent" };
    expect(() =>
      parseImportedReport(
        JSON.stringify({
          schema_version: "1.0",
          tool: "BanglaSecure Baseline",
          format: "banglasecure-json",
          findings: [invalid],
        }),
      ),
    ).toThrow("severity");
    expect(() =>
      parseImportedReport(
        JSON.stringify({
          schema_version: "1.0",
          tool: "BanglaSecure Baseline",
          format: "banglasecure-json",
          findings: [{ ...finding, references: ["javascript:alert(1)"] }],
        }),
      ),
    ).toThrow("references");
    expect(() => parseImportedReport(" ".repeat(2_000_001))).toThrow("2 MiB");
  });

  it.each([
    ["src/main.py:12", true],
    ["../secret.txt", false],
    ["/etc/passwd", false],
    ["C:\\private\\secret.txt", false],
    ["https://example.org/", false],
    ["safe\\folder\\file.py:2", true],
  ])("validates relative paths defensively: %s", (location, expected) => {
    expect(isSafeRelativeLocation(location)).toBe(expected);
  });
});
