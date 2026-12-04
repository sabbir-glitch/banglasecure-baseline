export type LocalSecretFinding = {
  category: string;
  evidence: string;
  filename: string;
  line: number;
  explanation: string;
  remediation: string;
};

type Detector = {
  category: string;
  pattern: RegExp;
  explanation: string;
  remediation: string;
};

const DETECTORS: Detector[] = [
  {
    category: "GitHub token-like value",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{20,100}\b/g,
    explanation: "A string resembles a GitHub access-token format.",
    remediation:
      "If genuine, revoke or rotate the credential and remove it from source history.",
  },
  {
    category: "AWS access-key identifier",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    explanation: "A string resembles an AWS access-key identifier.",
    remediation:
      "Review the identity and revoke exposed access keys through your provider.",
  },
  {
    category: "Private-key header",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    explanation: "A private-key header was found in the selected text.",
    remediation:
      "Remove the key from source and rotate or revoke it if it may be genuine.",
  },
  {
    category: "Credential assignment",
    pattern:
      /\b(?:api[_-]?key|access[_-]?token|password|secret)\b\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{12,})/gi,
    explanation: "A value was assigned to a credential-like field.",
    remediation:
      "Move credentials to a secret manager and rotate exposed values.",
  },
];

export const MAX_SECRET_FILE_BYTES = 1_000_000;
export const MAX_SECRET_TOTAL_BYTES = 3_000_000;
export const MAX_SECRET_FILES = 5;
// oxlint-disable-next-line no-control-regex -- These ranges strip controls from untrusted filenames.
const CONTROL_CHARACTERS = new RegExp("[\\u0000-\\u001f\\u007f]", "g");

export function scanTextLocally(
  text: string,
  filename = "pasted text",
): LocalSecretFinding[] {
  const findings: LocalSecretFinding[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const detector of DETECTORS) {
      detector.pattern.lastIndex = 0;
      if (detector.pattern.test(line)) {
        findings.push({
          category: detector.category,
          evidence: "[credential-like value redacted]",
          filename: filename.replace(CONTROL_CHARACTERS, "").slice(0, 180),
          line: index + 1,
          explanation: detector.explanation,
          remediation: detector.remediation,
        });
      }
    }
  });
  return findings;
}
