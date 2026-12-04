import { describe, expect, it } from "vitest";
import {
  createWebChallenge,
  normalizePublicDomain,
} from "../../src/lib/domain";

describe("DNS ownership challenge preparation", () => {
  it("normalizes a public hostname and produces the CLI-compatible token shape", () => {
    const fakeCrypto = {
      getRandomValues<T extends ArrayBufferView | null>(array: T): T {
        if (array instanceof Uint8Array) array.fill(15);
        return array;
      },
    } as Crypto;
    const challenge = createWebChallenge("Example.ORG", fakeCrypto);
    expect(challenge.domain).toBe("example.org");
    expect(challenge.recordName).toBe("_banglasecure-verification.example.org");
    expect(challenge.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(challenge.powershell).toContain("--verification-token");
    expect(challenge.powershell).toContain("--allow-network");
    expect(challenge.shell).toContain("banglasecure web-check example.org");
  });

  it.each([
    "https://example.org",
    "127.0.0.1",
    "localhost",
    "example.local",
    "example.org:443",
    "*.example.org",
  ])("rejects unsafe hostname input %s", (hostname) => {
    expect(() => normalizePublicDomain(hostname)).toThrow();
  });

  it("accepts a DNS hostname with an internationalized label and normalizes it", () => {
    expect(normalizePublicDomain("উদাহরণ.বাংলা")).toMatch(/^xn--/);
  });
});
