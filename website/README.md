# BanglaSecure Baseline website

This React/TypeScript application is a separate demonstration interface for
the BanglaSecure Baseline Python CLI. It does not execute the CLI, Gitleaks,
or pip-audit in Cloudflare Workers.

## Local development

Requires Node.js 24 LTS and npm. From this directory:

```powershell
npm ci
npm run format:check
npm run lint
npm run typecheck
npm test
npm run build
npm run worker:check
```

`npm run format:check` checks Prettier-supported files changed against
`origin/master` locally and against the event base commit in GitHub Actions.
It avoids reformatting unrelated files already present in the repository.

Vite hosts the frontend at `http://127.0.0.1:5173` and proxies `/api` to
Wrangler's local Worker at port 8787. Build the static assets before starting
the Worker. In two terminals:

```powershell
npm run build
npm run worker:dev
```

```powershell
npm run dev
```

The browser contacts the API only when a visitor explicitly submits supported
package-name/version pairs after the OSV disclosure. Automated tests stub all
network requests. No online scan runs automatically on page load or when an
example is selected.

## Data boundaries

- Dependency manifests are parsed in the browser. The Worker accepts only a
  bounded list of validated package-name/version pairs and queries the fixed
  OSV API host. The manifest and other lines are not sent.
- The browser-local secret quick scan uses selected defensive patterns; it is
  not Gitleaks. Pasted content and selected files are never sent to the API.
- DNS challenge tokens are generated using Web Crypto and retained only in
  page memory. The guided workflow does not publish DNS or perform a web
  assessment.
- JSON and SARIF reports are parsed in the browser and are not uploaded or
  stored by this application.
- The API has request-size/count limits, bounded upstream calls, response
  validation, no-store responses, a fixed upstream, and an approximate
  per-client rate limit of 10 requests per 60 seconds per Cloudflare location.
  Cloudflare's Rate Limiting API is not a strict global quota; cross-location
  limits require a separate durable design and are not configured here.
- Cloudflare necessarily handles normal connection metadata for hosted
  requests. The rate-limit key uses Cloudflare's client-address header; the
  Worker does not log the address or include it in OSV requests.

## Cloudflare Workers deployment

`wrangler.jsonc` configures one Worker, static assets from `dist/`, SPA
fallback, Worker-first routing for `/api` only, `workers_dev`, and a Cloudflare
Rate Limiting binding. The configured namespace ID must be unique in the
deploying account; change it if it conflicts with another rate-limit namespace. No account
binding, database, secret, custom domain, or paid service is required by the
application. After installing dependencies, building, and authenticating
Wrangler for an authorized Cloudflare account, run:

```powershell
npm run deploy
```

The command publishes to that account's `workers.dev` address. Account access
and deployment approval remain operator responsibilities; building locally
does not deploy the site.

## Diagnosing deployed OSV failures

From `website/`, stream logs from the deployed Worker with:

```powershell
npx wrangler tail banglasecure-baseline-demo
```

After reproducing one advisory request, find the `osv_upstream_failure` JSON
event. Fields are `stage`, `error_category`, and `timestamp`, with optional
`upstream_status`, `exception_name`, `redirect_hostname`,
`network_error_code`, and `network_error_category`. Stages are
`osv.querybatch` and `osv.advisory`. Categories are `network_exception`,
`redirect`, `http_error`, `http_429`, `timeout`, `response_read_exception`,
`malformed_json`, `invalid_response`, and `response_too_large`.

Redirects use manual handling and are not followed. Redirect events include
the HTTP status and, when valid, only the validated destination hostname, not
the complete URL. Fetch exceptions include an allowlisted exception name; a
bounded cause inspection may emit `network_error_code` and
`network_error_category` for allowlisted codes: `ENOTFOUND`, `EAI_AGAIN`,
`ECONNREFUSED`, `ECONNRESET`, `ETIMEDOUT`, `UND_ERR_CONNECT_TIMEOUT`,
`UND_ERR_HEADERS_TIMEOUT`, `UND_ERR_SOCKET`, `CERT_HAS_EXPIRED`,
`DEPTH_ZERO_SELF_SIGNED_CERT`, `SELF_SIGNED_CERT_IN_CHAIN`,
`UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `ERR_TLS_CERT_ALTNAME_INVALID`, and
`ERR_SSL_WRONG_VERSION_NUMBER`. Their categories are `dns_lookup_failed`,
`dns_temporary_failure`, `connection_refused`, `connection_reset`,
`connection_timeout`, `response_timeout`, `connection_failure`,
`tls_certificate_error`, and `tls_protocol_error`. Optional fields depend on
the failure. Treat them as diagnostic clues, not definitive proof of root
cause. The Worker never logs raw exception messages or causes, request or
response bodies, headers, dependency pairs, secrets, or stack traces.
