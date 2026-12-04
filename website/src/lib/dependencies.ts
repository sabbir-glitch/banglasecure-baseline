export type Dependency = { name: string; version: string };
export type UnsupportedRequirement = { line: number; reason: string };
export type ParsedManifest = {
  dependencies: Dependency[];
  unsupported: UnsupportedRequirement[];
};

const MAX_MANIFEST_BYTES = 16_384;
const MAX_DEPENDENCIES = 25;
const PACKAGE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const VERSION =
  /^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:[-_.]?(?:alpha|a|beta|b|preview|pre|c|rc))[-_.]?[0-9]+)?(?:(?:[-_.]?post)[-_.]?[0-9]+)?(?:(?:[-_.]?dev)[-_.]?[0-9]+)?(?:\+[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*)?$/i;
const PINNED_REQUIREMENT =
  /^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,199})==([A-Za-z0-9][A-Za-z0-9.+!_-]{0,63})\s*(?:#.*)?$/;

export function parseRequirementsManifest(input: string): ParsedManifest {
  if (new TextEncoder().encode(input).byteLength > MAX_MANIFEST_BYTES) {
    throw new Error("Manifest exceeds the 16 KiB limit.");
  }

  const dependencies: Dependency[] = [];
  const unsupported: UnsupportedRequirement[] = [];
  const seen = new Set<string>();
  const lines = input.split(/\r?\n/);

  lines.forEach((sourceLine, index) => {
    const lineNumber = index + 1;
    const line = sourceLine.trim();
    if (!line || line.startsWith("#")) return;
    if (sourceLine.length > 500) {
      unsupported.push({
        line: lineNumber,
        reason: "Line exceeds 500 characters.",
      });
      return;
    }

    const match = PINNED_REQUIREMENT.exec(sourceLine);
    if (!match) {
      unsupported.push({
        line: lineNumber,
        reason:
          "Only exact package==version pins without markers or URLs are supported.",
      });
      return;
    }

    const [, name, version] = match;
    if (!PACKAGE_NAME.test(name) || !VERSION.test(version)) {
      unsupported.push({
        line: lineNumber,
        reason: "Package name or version is malformed.",
      });
      return;
    }
    const normalized = name.toLowerCase().replace(/[-_.]+/g, "-");
    if (normalized.endsWith("-")) {
      unsupported.push({
        line: lineNumber,
        reason: "Package name is malformed.",
      });
      return;
    }
    if (seen.has(normalized)) {
      unsupported.push({
        line: lineNumber,
        reason: "Duplicate normalized package name.",
      });
      return;
    }
    seen.add(normalized);
    if (dependencies.length >= MAX_DEPENDENCIES) {
      unsupported.push({
        line: lineNumber,
        reason: "The 25-dependency request limit was reached.",
      });
      return;
    }
    dependencies.push({ name: normalized, version });
  });

  return { dependencies, unsupported };
}

export const MAX_ADVISORY_DEPENDENCIES = MAX_DEPENDENCIES;
