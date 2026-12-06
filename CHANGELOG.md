# Changelog

## 0.2.0 - 2026-12-06

### Added

- React and TypeScript interactive security demonstration website.
- Cloudflare Worker integration with the OSV vulnerability database.
- Browser-local secret-pattern scanning.
- JSON and SARIF 2.1.0 report explorer.
- Upstream diagnostic logging and rate limiting.
- Dependabot dependency monitoring.
- Automated Python and npm dependency audits.
- Responsible security vulnerability reporting policy.

### Improved

- SPF and DMARC record validation.
- Security-header policy assessment.
- HSTS protection for the hosted website.
- Keyboard accessibility and interactive tab navigation.
- Placeholder text contrast.
- OSV error diagnostics and documentation.
- Automated tests and GitHub Actions quality checks.

### Security and Limitations

- Preserves explicit network consent and DNS ownership verification.
- Requires dnspython 2.9.2 or newer to address CVE-2026-128089.
- Uses bounded, authorised security checks.
- Does not provide comprehensive penetration testing or guarantee
  that a system is secure.

## 0.1.0

### Added

- Python dependency vulnerability auditing through `pip-audit`, with explicit
  `--allow-advisory-network` consent before advisory and package-index queries.
- Local Gitleaks-based secret scanning with redacted findings and optional
  Git-history scanning.
- Authorized web configuration checks for HTTPS/TLS, selected security
  headers, and SPF/DMARC DNS records, protected by DNS ownership verification
  and explicit network consent.
- Structured findings with text, versioned JSON, and SARIF 2.1.0 reporting.
- English and Bangla summaries, impact descriptions, and remediation guidance
  where provided by the implemented findings.
- GitHub Actions quality checks on Python 3.12 and 3.13, including building
  distribution artifacts and smoke-testing the installed wheel and CLI in an
  isolated environment.

BanglaSecure Baseline is a limited security baseline, not a comprehensive
security assessment, and does not prove that an application or system is
secure.
