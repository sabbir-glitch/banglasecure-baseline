export type WebChallenge = {
  domain: string;
  recordName: string;
  token: string;
  powershell: string;
  shell: string;
};

export function normalizePublicDomain(input: string): string {
  const value = input;
  if (!value || value !== value.trim() || /[/\\:@?#\x5b\x5d%*\s]/.test(value)) {
    throw new Error(
      "Enter a hostname only, without a URL, port, path, or spaces.",
    );
  }
  let url: URL;
  try {
    url = new URL(`https://${value}`);
  } catch {
    throw new Error("Enter a valid public hostname.");
  }
  const domain = url.hostname.toLowerCase().replace(/\.$/, "");
  const labels = domain.split(".");
  if (
    url.username ||
    url.password ||
    url.port ||
    labels.length < 2 ||
    domain.length > 253 ||
    labels.some(
      (label) => !label || label.length > 63 || !/^[a-z0-9-]+$/.test(label),
    ) ||
    labels.some((label) => label.startsWith("-") || label.endsWith("-")) ||
    /^(localhost|.*\.(?:localhost|local|internal|test|invalid|example|home|lan|onion|arpa))$/.test(
      domain,
    ) ||
    /^\d+(?:\.\d+){3}$/.test(domain)
  ) {
    throw new Error(
      "Local, special-use, and IP-literal hostnames are not supported.",
    );
  }
  return domain;
}

export function createWebChallenge(
  input: string,
  cryptoApi: Crypto = crypto,
): WebChallenge {
  const domain = normalizePublicDomain(input);
  const bytes = cryptoApi.getRandomValues(new Uint8Array(32));
  const token = btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
  const recordName = `_banglasecure-verification.${domain}`;
  return {
    domain,
    recordName,
    token,
    powershell: `banglasecure web-check ${domain} --verification-token "${token}" --allow-network`,
    shell: `banglasecure web-check ${domain} --verification-token '${token}' --allow-network`,
  };
}
