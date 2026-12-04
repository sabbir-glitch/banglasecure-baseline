import { describe, expect, it } from "vitest";
import { parseRequirementsManifest } from "../../src/lib/dependencies";

describe("parseRequirementsManifest", () => {
  it("parses exact pins, comments and normalized package names", () => {
    expect(
      parseRequirementsManifest(
        "# local manifest\nRequests==2.31.0  # pinned\nmy_pkg==1.0rc1\n",
      ),
    ).toEqual({
      dependencies: [
        { name: "requests", version: "2.31.0" },
        { name: "my-pkg", version: "1.0rc1" },
      ],
      unsupported: [],
    });
  });

  it.each([
    "requests>=2.0",
    'requests==2.0; python_version < "3.13"',
    "git+https://example.invalid/repo.git",
    "requests",
    "-e .",
  ])("does not guess unsupported syntax: %s", (line) => {
    const result = parseRequirementsManifest(line);
    expect(result.dependencies).toEqual([]);
    expect(result.unsupported).toHaveLength(1);
    expect(result.unsupported[0].reason).toMatch(/only exact/i);
  });

  it.each(["requests==1..2", "requests==not-a-version"])(
    "rejects malformed pinned versions: %s",
    (line) => {
      const result = parseRequirementsManifest(line);
      expect(result.dependencies).toEqual([]);
      expect(result.unsupported[0].reason).toMatch(/malformed/i);
    },
  );

  it("accepts a pinned PEP 440 pre-release with an epoch and local version", () => {
    expect(
      parseRequirementsManifest("sample_pkg==1!2.0rc1.post2.dev1+cpu")
        .dependencies,
    ).toEqual([{ name: "sample-pkg", version: "1!2.0rc1.post2.dev1+cpu" }]);
  });

  it("reports malformed pins without echoing their source line", () => {
    const result = parseRequirementsManifest("bad name==1.0");
    expect(result.dependencies).toEqual([]);
    expect(result.unsupported[0].line).toBe(1);
    expect(result.unsupported[0]).not.toHaveProperty("source");
  });

  it("rejects duplicate normalized names", () => {
    const result = parseRequirementsManifest("my.pkg==1\nmy_pkg==2");
    expect(result.dependencies).toEqual([{ name: "my-pkg", version: "1" }]);
    expect(result.unsupported[0].reason).toContain("Duplicate");
  });

  it("marks lines beyond the request cap as unsupported", () => {
    const input = Array.from(
      { length: 26 },
      (_, index) => `pkg${index}==1.0`,
    ).join("\n");
    const result = parseRequirementsManifest(input);
    expect(result.dependencies).toHaveLength(25);
    expect(result.unsupported).toEqual([
      { line: 26, reason: "The 25-dependency request limit was reached." },
    ]);
  });

  it("rejects oversized manifests", () => {
    expect(() => parseRequirementsManifest("x".repeat(16_385))).toThrow(
      "16 KiB",
    );
  });
});
