import { describe, expect, it } from "vitest";
import { scanTextLocally } from "../../src/lib/secret-scan";

describe("browser-local secret quick scan", () => {
  it("detects supported synthetic patterns and never returns matched values", () => {
    const source =
      "GITHUB_TOKEN=ghp_SYNTHETICDEMOONLY1234567890123456789012\nAWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n";
    const findings = scanTextLocally(source, "sample.env");
    expect(findings.map((finding) => finding.category)).toEqual([
      "GitHub token-like value",
      "AWS access-key identifier",
    ]);
    expect(
      findings.every(
        (finding) => finding.evidence === "[credential-like value redacted]",
      ),
    ).toBe(true);
    expect(JSON.stringify(findings)).not.toContain("SYNTHETICDEMOONLY");
    expect(JSON.stringify(findings)).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(findings[0]).toMatchObject({ filename: "sample.env", line: 1 });
  });

  it("does not invent a finding for ordinary text", () => {
    expect(scanTextLocally("hello from a synthetic sample")).toEqual([]);
  });

  it("redacts private-key markers and credential assignments", () => {
    const findings = scanTextLocally(
      '-----BEGIN RSA PRIVATE KEY-----\npassword = "a-very-long-synthetic-value-123"',
    );
    expect(findings).toHaveLength(2);
    expect(JSON.stringify(findings)).not.toContain(
      "a-very-long-synthetic-value-123",
    );
  });

  it("strips control characters from filenames", () => {
    expect(
      scanTextLocally("AKIAABCDEFGHIJKLMNOP", "bad\u0000name.txt")[0].filename,
    ).toBe("badname.txt");
  });
});
