import { useMemo, useRef, useState } from "react";
import type {
  ChangeEvent,
  FormEvent,
  KeyboardEvent as ReactKeyboardEvent,
} from "react";
import {
  MAX_ADVISORY_DEPENDENCIES,
  parseRequirementsManifest,
} from "./lib/dependencies";
import type { Dependency, ParsedManifest } from "./lib/dependencies";
import {
  MAX_SECRET_FILE_BYTES,
  MAX_SECRET_FILES,
  MAX_SECRET_TOTAL_BYTES,
  scanTextLocally,
} from "./lib/secret-scan";
import type { LocalSecretFinding } from "./lib/secret-scan";
import { createWebChallenge } from "./lib/domain";
import type { WebChallenge } from "./lib/domain";
import {
  MAX_REPORT_BYTES,
  SEVERITIES,
  isSafeRelativeLocation,
  parseImportedReport,
} from "./lib/reports";
import type {
  ImportedFinding,
  ImportedReport,
  ReportSeverity,
} from "./lib/reports";

const REPOSITORY_URL = "https://github.com/sabbir-glitch/banglasecure-baseline";
const SYNTHETIC_REQUIREMENTS =
  "# Synthetic demo input — no lookup runs until you submit with consent\nDjango==4.2.0\nrequests==2.31.0\n";
const SYNTHETIC_SECRET_TEXT =
  "# Synthetic examples only\nGITHUB_TOKEN=ghp_SYNTHETICDEMOONLY1234567890123456789012\nAWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n";

const SYNTHETIC_FINDING: ImportedFinding = {
  finding_id: "DEMO-WEB-001",
  title: "Synthetic example: selected header observation",
  severity: "unassessed",
  category: "web-configuration",
  summary_en:
    "This illustrative finding was not produced by assessing a real website.",
  summary_bn: "এই উদাহরণটি কোনো বাস্তব ওয়েবসাইট পরীক্ষা করে তৈরি করা হয়নি।",
  safe_evidence:
    "Synthetic evidence: a sample response omitted a selected security header.",
  impact_en:
    "A missing header can reduce a browser protection, depending on application context.",
  impact_bn:
    "অ্যাপ্লিকেশনের প্রেক্ষাপট অনুযায়ী অনুপস্থিত হেডার ব্রাউজার সুরক্ষা কমাতে পারে।",
  remediation_en:
    "Review the application requirements and configure an appropriate response header.",
  remediation_bn:
    "অ্যাপ্লিকেশনের প্রয়োজন পর্যালোচনা করে উপযুক্ত রেসপন্স হেডার কনফিগার করুন।",
  references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers"],
  location: "https://synthetic.example/",
};

const SYNTHETIC_JSON = JSON.stringify(
  {
    schema_version: "1.0",
    tool: "BanglaSecure Baseline",
    format: "banglasecure-json",
    findings: [SYNTHETIC_FINDING],
  },
  null,
  2,
);

const SYNTHETIC_SARIF = JSON.stringify(
  {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "BanglaSecure Baseline",
            rules: [{ id: SYNTHETIC_FINDING.finding_id }],
          },
        },
        results: [
          {
            ruleId: SYNTHETIC_FINDING.finding_id,
            level: "note",
            message: { text: SYNTHETIC_FINDING.summary_en },
            properties: { ...SYNTHETIC_FINDING },
          },
        ],
      },
    ],
  },
  null,
  2,
);

type Advisory = {
  id: string;
  aliases: string[];
  summary: string | null;
  published: string | null;
  modified: string | null;
  severities: { type: string; score: string }[];
  affected: {
    package: string;
    ranges: { type: string; events: unknown[] }[];
  }[];
  references: string[];
};
type AdvisoryResult = Dependency & {
  status: "complete" | "partial";
  advisories: Advisory[];
};
type AdvisoryResponse = {
  status: "complete" | "partial";
  dependencies: AdvisoryResult[];
};
type DemoTab = "dependencies" | "secrets" | "web";
const DEMO_TABS: { id: DemoTab; label: string }[] = [
  { id: "dependencies", label: "Dependency advisory" },
  { id: "secrets", label: "Browser-local secrets" },
  { id: "web", label: "Authorised web setup" },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringList(value: unknown, pattern?: RegExp): value is string[] {
  return (
    Array.isArray(value) &&
    value.length <= 100 &&
    value.every(
      (item) =>
        typeof item === "string" &&
        item.length <= 2_000 &&
        (!pattern || pattern.test(item)),
    )
  );
}

function isAdvisory(value: unknown): value is Advisory {
  if (
    !isRecord(value) ||
    typeof value.id !== "string" ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value.id) ||
    !stringList(value.aliases) ||
    (value.summary !== null &&
      (typeof value.summary !== "string" || value.summary.length > 4_000)) ||
    (value.published !== null &&
      (typeof value.published !== "string" || value.published.length > 64)) ||
    (value.modified !== null &&
      (typeof value.modified !== "string" || value.modified.length > 64)) ||
    !Array.isArray(value.severities) ||
    !Array.isArray(value.affected) ||
    !stringList(value.references, /^https?:\/\//i)
  )
    return false;
  if (
    !value.severities.every(
      (severity) =>
        isRecord(severity) &&
        typeof severity.type === "string" &&
        severity.type.length <= 80 &&
        typeof severity.score === "string" &&
        severity.score.length <= 200,
    ) ||
    !value.affected.every(
      (affected) =>
        isRecord(affected) &&
        typeof affected.package === "string" &&
        affected.package.length <= 200 &&
        Array.isArray(affected.ranges) &&
        affected.ranges.every(
          (range) =>
            isRecord(range) &&
            typeof range.type === "string" &&
            range.type.length <= 40 &&
            Array.isArray(range.events) &&
            range.events.every(
              (event) =>
                isRecord(event) &&
                Object.entries(event).every(
                  ([key, item]) =>
                    ["introduced", "fixed", "last_affected", "limit"].includes(
                      key,
                    ) &&
                    typeof item === "string" &&
                    item.length <= 128,
                ),
            ),
        ),
    )
  )
    return false;
  return true;
}

function responseIsValid(value: unknown): value is AdvisoryResponse {
  return (
    isRecord(value) &&
    (value.status === "complete" || value.status === "partial") &&
    Array.isArray(value.dependencies) &&
    value.dependencies.every(
      (item) =>
        isRecord(item) &&
        typeof item.name === "string" &&
        /^[a-z0-9][a-z0-9-]{0,199}$/.test(item.name) &&
        typeof item.version === "string" &&
        /^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,63}$/.test(item.version) &&
        (item.status === "complete" || item.status === "partial") &&
        Array.isArray(item.advisories) &&
        item.advisories.length <= 100 &&
        item.advisories.every(isAdvisory),
    )
  );
}

async function requestAdvisories(
  dependencies: Dependency[],
  signal: AbortSignal,
): Promise<AdvisoryResponse> {
  const response = await fetch("/api/dependency-advisories", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({ dependencies }),
    signal,
  });
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const message =
      isRecord(payload) &&
      isRecord(payload.error) &&
      typeof payload.error.message === "string"
        ? payload.error.message
        : "The advisory lookup could not be completed.";
    throw new Error(message);
  }
  if (!responseIsValid(payload))
    throw new Error("The advisory service returned an unsupported response.");
  const expected = new Set(
    dependencies.map(({ name, version }) => `${name}\0${version}`),
  );
  if (
    payload.dependencies.length !== dependencies.length ||
    payload.dependencies.some(
      ({ name, version }) => !expected.delete(`${name}\0${version}`),
    ) ||
    expected.size
  ) {
    throw new Error(
      "The advisory service returned results for an unexpected package set.",
    );
  }
  return payload;
}

function safeRangeSummary(range: unknown): string[] {
  if (
    !isRecord(range) ||
    typeof range.type !== "string" ||
    !Array.isArray(range.events)
  )
    return [];
  return range.events.flatMap((event) => {
    if (!isRecord(event)) return [];
    for (const key of ["introduced", "fixed", "last_affected", "limit"]) {
      if (typeof event[key] === "string" && event[key].length <= 100) {
        return [`${key.replace("_", " ")} ${event[key]}`];
      }
    }
    return [];
  });
}

function CopyButton({
  value,
  label = "Copy",
}: {
  value: string;
  label?: string;
}) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
      setCopyError(true);
    }
  }
  return (
    <>
      <button
        className="button button-outline button-small"
        type="button"
        onClick={copy}
      >
        {copied ? "Copied" : label}
      </button>
      {copyError && (
        <span className="copy-error" role="status">
          Copy unavailable; select and copy manually.
        </span>
      )}
    </>
  );
}

function CountCard({ label, value }: { label: string; value: number }) {
  return (
    <div className="count-card">
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

function FindingCard({ finding }: { finding: ImportedFinding }) {
  return (
    <details className="finding-card">
      <summary>
        <span className={`severity severity-${finding.severity}`}>
          {finding.severity}
        </span>
        <span className="finding-title">{finding.title}</span>
        <span className="finding-id">{finding.finding_id}</span>
      </summary>
      <div className="finding-details">
        <p>{finding.summary_en}</p>
        {finding.summary_bn && (
          <p lang="bn" className="bangla-text">
            {finding.summary_bn}
          </p>
        )}
        <dl>
          <dt>Category</dt>
          <dd>{finding.category}</dd>
          <dt>Evidence</dt>
          <dd>{finding.safe_evidence}</dd>
          <dt>Potential impact</dt>
          <dd>{finding.impact_en}</dd>
          {finding.impact_bn && (
            <>
              <dt>প্রভাব</dt>
              <dd lang="bn">{finding.impact_bn}</dd>
            </>
          )}
          <dt>Suggested next step</dt>
          <dd>{finding.remediation_en}</dd>
          {finding.remediation_bn && (
            <>
              <dt>প্রতিকার</dt>
              <dd lang="bn">{finding.remediation_bn}</dd>
            </>
          )}
          {isSafeRelativeLocation(finding.location) && (
            <>
              <dt>Relative location</dt>
              <dd>
                <code>{finding.location}</code>
              </dd>
            </>
          )}
        </dl>
        {finding.references.length > 0 && (
          <div className="reference-list">
            <strong>References (opened only when selected)</strong>
            {finding.references.map((reference) => (
              <a
                key={reference}
                href={reference}
                target="_blank"
                rel="noreferrer"
              >
                {reference}
              </a>
            ))}
          </div>
        )}
      </div>
    </details>
  );
}

function App() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<DemoTab>("dependencies");
  const [requirements, setRequirements] = useState("");
  const [dependencyResult, setDependencyResult] =
    useState<AdvisoryResponse | null>(null);
  const [dependencyUnsupported, setDependencyUnsupported] = useState<
    ParsedManifest["unsupported"]
  >([]);
  const [dependencyStatus, setDependencyStatus] = useState("");
  const [dependencyLoading, setDependencyLoading] = useState(false);
  const [secretText, setSecretText] = useState("");
  const [secretFindings, setSecretFindings] = useState<
    LocalSecretFinding[] | null
  >(null);
  const [secretStatus, setSecretStatus] = useState("");
  const [challengeDomain, setChallengeDomain] = useState("");
  const [challenge, setChallenge] = useState<WebChallenge | null>(null);
  const [challengeError, setChallengeError] = useState("");
  const [importedReport, setImportedReport] = useState<ImportedReport | null>(
    null,
  );
  const [reportError, setReportError] = useState("");
  const [severityFilter, setSeverityFilter] = useState<ReportSeverity | "all">(
    "all",
  );
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [reportSearch, setReportSearch] = useState("");
  const [showSyntheticWeb, setShowSyntheticWeb] = useState(false);
  const [sampleReport, setSampleReport] = useState("");
  const reportInput = useRef<HTMLInputElement>(null);
  const secretInput = useRef<HTMLInputElement>(null);
  const dependencyInput = useRef<HTMLInputElement>(null);
  const demoTabRefs = useRef<Record<DemoTab, HTMLButtonElement | null>>({
    dependencies: null,
    secrets: null,
    web: null,
  });

  function handleDemoTabKeyDown(
    event: ReactKeyboardEvent<HTMLButtonElement>,
    currentTab: DemoTab,
  ) {
    const currentIndex = DEMO_TABS.findIndex(({ id }) => id === currentTab);
    let nextIndex: number;
    switch (event.key) {
      case "ArrowRight":
        nextIndex = (currentIndex + 1) % DEMO_TABS.length;
        break;
      case "ArrowLeft":
        nextIndex = (currentIndex + DEMO_TABS.length - 1) % DEMO_TABS.length;
        break;
      case "Home":
        nextIndex = 0;
        break;
      case "End":
        nextIndex = DEMO_TABS.length - 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    const nextTab = DEMO_TABS[nextIndex].id;
    setActiveTab(nextTab);
    demoTabRefs.current[nextTab]?.focus();
  }

  const categories = useMemo(
    () =>
      [
        ...new Set(
          importedReport?.findings.map((finding) => finding.category) ?? [],
        ),
      ].sort(),
    [importedReport],
  );
  const filteredFindings = useMemo(() => {
    const findings = importedReport?.findings ?? [];
    const query = reportSearch.trim().toLowerCase();
    return findings.filter((finding) => {
      const matchesSeverity =
        severityFilter === "all" || finding.severity === severityFilter;
      const matchesCategory =
        categoryFilter === "all" || finding.category === categoryFilter;
      const haystack = [
        finding.title,
        finding.summary_en,
        finding.summary_bn,
        finding.finding_id,
        finding.safe_evidence,
      ]
        .join(" ")
        .toLowerCase();
      return (
        matchesSeverity &&
        matchesCategory &&
        (!query || haystack.includes(query))
      );
    });
  }, [categoryFilter, importedReport, reportSearch, severityFilter]);

  async function loadDependencyFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".txt") || file.size > 16_384) {
      setDependencyStatus(
        "Choose a requirements-style .txt file up to 16 KiB.",
      );
      return;
    }
    setRequirements(await file.text());
    setDependencyResult(null);
    setDependencyStatus("Manifest read locally. Nothing has been sent.");
    event.target.value = "";
  }

  async function runDependencyLookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDependencyResult(null);
    let parsed: ParsedManifest;
    try {
      parsed = parseRequirementsManifest(requirements);
    } catch (error) {
      setDependencyStatus(
        error instanceof Error
          ? error.message
          : "Manifest could not be parsed.",
      );
      return;
    }
    setDependencyUnsupported(parsed.unsupported);
    if (parsed.dependencies.length === 0) {
      setDependencyStatus(
        "No supported pinned dependencies were found; no request was sent.",
      );
      return;
    }
    setDependencyLoading(true);
    setDependencyStatus(
      `Checking ${parsed.dependencies.length} pinned package version(s) with OSV…`,
    );
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 20_000);
    try {
      const result = await requestAdvisories(
        parsed.dependencies,
        controller.signal,
      );
      setDependencyResult(result);
      setDependencyStatus(
        result.status === "partial" || parsed.unsupported.length > 0
          ? "Partially completed: some manifest entries were unsupported or OSV results were incomplete. This is not a clean audit."
          : result.dependencies.some(
                (dependency) => dependency.advisories.length > 0,
              )
            ? "Completed with matching advisories. Review each published advisory and affected range."
            : "Completed with no matching advisories for the supported pinned versions. This does not prove a project is secure.",
      );
    } catch (error) {
      setDependencyStatus(
        error instanceof DOMException && error.name === "AbortError"
          ? "Failed to complete: the advisory request timed out."
          : `Failed to complete: ${error instanceof Error ? error.message : "unexpected API response."}`,
      );
    } finally {
      window.clearTimeout(timeout);
      setDependencyLoading(false);
    }
  }

  async function loadSecretFiles(event: ChangeEvent<HTMLInputElement>) {
    const files = Array.from(event.target.files ?? []);
    event.target.value = "";
    if (files.length > MAX_SECRET_FILES) {
      setSecretStatus(
        `Choose no more than ${MAX_SECRET_FILES} local text files.`,
      );
      return;
    }
    const total = files.reduce((sum, file) => sum + file.size, 0);
    if (
      total > MAX_SECRET_TOTAL_BYTES ||
      files.some(
        (file) =>
          file.size > MAX_SECRET_FILE_BYTES ||
          !/\.(?:txt|py|js|ts|json|ya?ml|env|toml|ini|cfg|md|html|css|sh|ps1)$/i.test(
            file.name,
          ) ||
          (file.type !== "" &&
            !file.type.startsWith("text/") &&
            file.type !== "application/json"),
      )
    ) {
      setSecretStatus(
        "Select text files within the 1 MiB per-file and 3 MiB aggregate limits.",
      );
      return;
    }
    try {
      const scanned = await Promise.all(
        files.map(async (file) => {
          const text = await file.text();
          if (text.includes("\0"))
            throw new Error("Binary input is not supported.");
          return scanTextLocally(text, file.name);
        }),
      );
      setSecretFindings(scanned.flat());
      setSecretStatus(
        `Browser-local pattern scan finished for ${files.length} file(s). No contents were uploaded.`,
      );
    } catch {
      setSecretStatus("A selected local text file could not be read.");
    }
  }

  function runSecretScan() {
    setSecretFindings(scanTextLocally(secretText));
    setSecretStatus(
      "Browser-local pattern scan finished. No content was sent to a server.",
    );
  }

  function clearSecretScan() {
    setSecretText("");
    setSecretFindings(null);
    setSecretStatus("Local input and results cleared from this page.");
    if (secretInput.current) secretInput.current.value = "";
  }

  function makeChallenge(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setChallenge(null);
    setChallengeError("");
    try {
      setChallenge(createWebChallenge(challengeDomain));
    } catch (error) {
      setChallengeError(
        error instanceof Error
          ? error.message
          : "Could not generate the challenge.",
      );
    }
  }

  async function readReport(file: File) {
    setImportedReport(null);
    setReportError("");
    if (file.size > MAX_REPORT_BYTES) {
      setReportError("Report exceeds the 2 MiB limit.");
      return;
    }
    try {
      const report = parseImportedReport(await file.text());
      setSeverityFilter("all");
      setCategoryFilter("all");
      setReportSearch("");
      setImportedReport(report);
    } catch (error) {
      setReportError(
        error instanceof Error
          ? error.message
          : "The report could not be validated.",
      );
    }
  }

  function loadSampleReport(format: "json" | "sarif") {
    const text = format === "json" ? SYNTHETIC_JSON : SYNTHETIC_SARIF;
    setSampleReport(text);
    setReportError("");
    try {
      const report = parseImportedReport(text);
      setSeverityFilter("all");
      setCategoryFilter("all");
      setReportSearch("");
      setImportedReport(report);
    } catch (error) {
      setImportedReport(null);
      setReportError(
        error instanceof Error
          ? error.message
          : "Synthetic sample could not be loaded.",
      );
    }
  }

  function removeReport() {
    setImportedReport(null);
    setReportError("");
    setReportSearch("");
    setSeverityFilter("all");
    setCategoryFilter("all");
    setSampleReport("");
    if (reportInput.current) reportInput.current.value = "";
  }

  function downloadAdvisoryResults() {
    if (!dependencyResult) return;
    const blob = new Blob([JSON.stringify(dependencyResult, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "banglasecure-osv-quick-check.json";
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const findingTotal =
    dependencyResult?.dependencies.reduce(
      (count, dependency) => count + dependency.advisories.length,
      0,
    ) ?? 0;

  return (
    <>
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="site-header">
        <div className="header-inner">
          <a
            className="brand"
            href="#home"
            aria-label="BanglaSecure Baseline home"
          >
            <span className="brand-mark" aria-hidden="true">
              B
            </span>
            <span>
              <strong>BanglaSecure</strong>
              <small>BASELINE TOOLKIT</small>
            </span>
          </a>
          <button
            type="button"
            className="menu-toggle"
            aria-expanded={menuOpen}
            aria-controls="primary-navigation"
            onClick={() => setMenuOpen(!menuOpen)}
          >
            {menuOpen ? "Close menu" : "Menu"}
          </button>
          <nav
            id="primary-navigation"
            className={menuOpen ? "nav-open" : ""}
            aria-label="Primary"
          >
            {[
              ["Home", "#home"],
              ["Interactive Demo", "#demo"],
              ["Security Tools", "#tools"],
              ["Report Explorer", "#reports"],
              ["How It Works", "#how-it-works"],
              ["Documentation", "#docs"],
              ["Privacy & Limits", "#privacy"],
            ].map(([label, href]) => (
              <a key={href} href={href} onClick={() => setMenuOpen(false)}>
                {label}
              </a>
            ))}
            <a
              className="nav-github"
              href={REPOSITORY_URL}
              target="_blank"
              rel="noreferrer"
            >
              GitHub Repository <span aria-hidden="true">↗</span>
            </a>
          </nav>
        </div>
      </header>

      <main id="main">
        <section id="home" className="hero-section">
          <div className="page-shell hero-grid">
            <div className="hero-copy">
              <p className="eyebrow">
                <span className="status-dot" /> OPEN-SOURCE DEFENSIVE SECURITY
                TOOLKIT
              </p>
              <h1>
                Practical security checks. <em>Clearer findings.</em> Safer
                development.
              </h1>
              <p className="hero-lede">
                BanglaSecure Baseline helps developers and small organisations
                identify selected dependency, secret-management and
                website-configuration risks through accessible defensive checks.
              </p>
              <div className="hero-actions">
                <a className="button button-primary" href="#demo">
                  Explore the live demo <span aria-hidden="true">→</span>
                </a>
                <a
                  className="button button-outline"
                  href={REPOSITORY_URL}
                  target="_blank"
                  rel="noreferrer"
                >
                  View source on GitHub ↗
                </a>
                <a className="button button-outline" href="#docs">
                  Run BanglaSecure locally
                </a>
              </div>
              <p className="hero-caveat">
                A limited security baseline—not a penetration test, exhaustive
                audit, or proof that a system is secure.
              </p>
            </div>
            <aside
              className="hero-console"
              aria-label="Synthetic CLI example; no scan was run"
            >
              <div className="console-top">
                <span>SYNTHETIC EXAMPLE - NO SCAN WAS RUN</span>
                <span className="console-state">EXAMPLE</span>
              </div>
              <div className="console-command">
                <span className="prompt">$</span> banglasecure secret-scan
                .\project
              </div>
              <div className="console-result">
                <span className="result-number">01</span>
                <span>
                  <strong>Possible credential pattern</strong>
                  <small>safe evidence · project/settings.py:42</small>
                </span>
                <span className="severity severity-unassessed">UNASSESSED</span>
              </div>
              <div className="console-foot">
                <span>Gitleaks runs on your machine</span>
                <span>↳ findings are redacted</span>
              </div>
            </aside>
          </div>
          <div className="hero-bottom page-shell">
            <span>BUILT FOR SMALL TEAMS & PRACTICAL LEARNING</span>
            <span>Privacy-conscious by design</span>
            <span>English + Bangla findings</span>
            <span>CLI remains the source of truth</span>
          </div>
        </section>

        <section id="tools" className="section section-light">
          <div className="page-shell">
            <div className="section-heading">
              <div>
                <p className="eyebrow">THE TOOLKIT</p>
                <h2>Three focused checks. One clear workflow.</h2>
              </div>
              <p>
                The website demonstrates selected, safe subsets. The installed
                Python CLI performs the full supported checks locally.
              </p>
            </div>
            <div className="tool-grid">
              <article className="tool-card">
                <span className="tool-index">01 / DEPENDENCIES</span>
                <h3>Dependency vulnerability audit</h3>
                <p>
                  The CLI runs pip-audit against supported Python manifests
                  after explicit consent. This web demo sends only parsed exact
                  pins to OSV; it is narrower and not equivalent.
                </p>
                <code>
                  banglasecure dependency-audit . --allow-advisory-network
                </code>
                <a href="#demo" onClick={() => setActiveTab("dependencies")}>
                  Try the OSV quick check →
                </a>
              </article>
              <article className="tool-card">
                <span className="tool-index">02 / SECRETS</span>
                <h3>Secret scanning</h3>
                <p>
                  The CLI runs separately installed Gitleaks locally, with
                  redacted findings. The browser quick scan uses only a few
                  documented patterns and does not upload content.
                </p>
                <code>banglasecure secret-scan .\project</code>
                <a href="#demo" onClick={() => setActiveTab("secrets")}>
                  Try the browser-local quick scan →
                </a>
              </article>
              <article className="tool-card">
                <span className="tool-index">03 / WEB CONFIGURATION</span>
                <h3>Authorised web checks</h3>
                <p>
                  The CLI requires a DNS ownership token and explicit network
                  consent before selected DNS, validated HTTPS/TLS, and
                  security-header checks.
                </p>
                <code>
                  banglasecure web-check host --verification-token TOKEN
                  --allow-network
                </code>
                <a href="#demo" onClick={() => setActiveTab("web")}>
                  Prepare an authorised CLI check →
                </a>
              </article>
            </div>
          </div>
        </section>

        <section id="demo" className="section demo-section">
          <div className="page-shell">
            <div className="section-heading section-heading-on-dark">
              <div>
                <p className="eyebrow">INTERACTIVE WORKBENCH</p>
                <h2>Explore the checks—without pretending.</h2>
              </div>
              <p>
                Each workflow clearly shows what runs locally, what contacts
                OSV, and what still requires the Python CLI.
              </p>
            </div>
            <div className="demo-frame">
              <div
                className="demo-tabs"
                role="tablist"
                aria-label="Interactive security demonstration"
              >
                {DEMO_TABS.map(({ id, label }) => (
                  <button
                    key={id}
                    ref={(element) => {
                      demoTabRefs.current[id] = element;
                    }}
                    id={`${id}-tab`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === id}
                    aria-controls={`${id}-panel`}
                    tabIndex={activeTab === id ? 0 : -1}
                    onClick={() => setActiveTab(id)}
                    onKeyDown={(event) => handleDemoTabKeyDown(event, id)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <section
                hidden={activeTab !== "dependencies"}
                id="dependencies-panel"
                role="tabpanel"
                className="demo-panel"
                aria-labelledby="dependencies-tab"
                tabIndex={0}
              >
                <div className="panel-intro">
                  <span className="panel-kicker">
                    SUPPLEMENTARY ONLINE LOOKUP
                  </span>
                  <h3>Check exact Python version pins with OSV</h3>
                  <p>
                    Only direct <code>name==version</code> lines are sent after
                    consent. Ranges, markers, URLs, and dynamic declarations are
                    listed as unsupported—not guessed.
                  </p>
                </div>
                <div className="privacy-callout">
                  <strong>Before you continue:</strong> package names and exact
                  versions will be sent to <code>api.osv.dev</code>. No full
                  manifest, files, source, credentials, or report are sent.
                </div>
                <form onSubmit={runDependencyLookup} className="form-stack">
                  <label htmlFor="requirements-input">
                    Requirements-style manifest{" "}
                    <span className="muted">
                      (up to 16 KiB; max {MAX_ADVISORY_DEPENDENCIES} checked
                      pins)
                    </span>
                  </label>
                  <textarea
                    id="requirements-input"
                    rows={6}
                    value={requirements}
                    onChange={(event) => {
                      setRequirements(event.target.value);
                      setDependencyResult(null);
                      setDependencyUnsupported([]);
                      setDependencyStatus("");
                    }}
                    placeholder={"requests==2.31.0\n# add exact pins here"}
                    spellCheck={false}
                  />
                  <input
                    ref={dependencyInput}
                    className="visually-hidden"
                    type="file"
                    accept=".txt,text/plain"
                    onChange={loadDependencyFile}
                    aria-label="Select a requirements text file"
                  />
                  <div className="form-actions">
                    <button
                      type="button"
                      className="button button-outline"
                      onClick={() => dependencyInput.current?.click()}
                    >
                      Choose .txt file
                    </button>
                    <button
                      type="button"
                      className="text-button"
                      onClick={() => {
                        setRequirements(SYNTHETIC_REQUIREMENTS);
                        setDependencyResult(null);
                        setDependencyStatus(
                          "Synthetic manifest loaded. No lookup has run.",
                        );
                      }}
                    >
                      Load synthetic input
                    </button>
                    <button
                      className="button button-primary"
                      type="submit"
                      disabled={dependencyLoading}
                    >
                      {dependencyLoading ? "Checking…" : "Agree & check OSV"}
                    </button>
                  </div>
                </form>
                <p className="status-line" role="status" aria-live="polite">
                  {dependencyStatus || "No request has been made."}
                </p>
                {dependencyUnsupported.length > 0 && (
                  <div className="notice notice-warning">
                    <strong>
                      Partial scope — {dependencyUnsupported.length} unsupported
                      line(s)
                    </strong>
                    <ul>
                      {dependencyUnsupported.map((entry) => (
                        <li key={`${entry.line}-${entry.reason}`}>
                          Line {entry.line}: {entry.reason}
                        </li>
                      ))}
                    </ul>
                    Unsupported entries were not sent. This result cannot be
                    called a complete audit.
                  </div>
                )}
                {dependencyResult && (
                  <div className="results-block" aria-live="polite">
                    <div className="result-summary">
                      <CountCard
                        label="Pinned versions checked"
                        value={dependencyResult.dependencies.length}
                      />
                      <CountCard
                        label="Matching advisories returned"
                        value={findingTotal}
                      />
                      <CountCard
                        label="Unsupported lines"
                        value={dependencyUnsupported.length}
                      />
                    </div>
                    <div
                      className={`notice ${dependencyResult.status === "partial" || dependencyUnsupported.length ? "notice-warning" : "notice-success"}`}
                    >
                      <strong>
                        {dependencyResult.status === "partial" ||
                        dependencyUnsupported.length
                          ? "Partially completed"
                          : findingTotal
                            ? "Completed with matching advisories"
                            : "Completed with no matching advisories"}
                      </strong>
                      <p>
                        No matching result is not proof of safety; this
                        supplementary check only covers the supported exact
                        pins.
                      </p>
                    </div>
                    {dependencyResult.dependencies.map((dependency) => (
                      <article
                        key={`${dependency.name}@${dependency.version}`}
                        className="advisory-dependency"
                      >
                        <h4>
                          {dependency.name} <code>{dependency.version}</code>
                        </h4>
                        {dependency.status === "partial" && (
                          <p className="warning-text">
                            Some OSV results are paginated; this package result
                            is incomplete.
                          </p>
                        )}
                        {!dependency.advisories.length && (
                          <p>
                            No matching advisory IDs were returned for this
                            exact query.
                          </p>
                        )}
                        {dependency.advisories.map((advisory) => (
                          <div key={advisory.id} className="advisory-card">
                            <div className="advisory-title">
                              <strong>{advisory.id}</strong>
                              {advisory.severities.map((severity) => (
                                <span
                                  className="severity-score"
                                  key={`${severity.type}-${severity.score}`}
                                >
                                  {severity.type}: {severity.score}
                                </span>
                              ))}
                            </div>
                            {advisory.aliases.length > 0 && (
                              <p>Aliases: {advisory.aliases.join(", ")}</p>
                            )}
                            <p>
                              {advisory.summary ||
                                "Advisory summary unavailable from OSV."}
                            </p>
                            <p className="muted">
                              Published: {advisory.published || "unavailable"} ·
                              Modified: {advisory.modified || "unavailable"}
                            </p>
                            {advisory.affected.map((affected, index) => (
                              <div
                                className="affected-block"
                                key={`${affected.package}-${index}`}
                              >
                                <strong>
                                  Affected package record: {affected.package}
                                </strong>
                                {affected.ranges
                                  .flatMap((range) => safeRangeSummary(range))
                                  .map((event, eventIndex) => (
                                    <span key={`${event}-${eventIndex}`}>
                                      {event}
                                    </span>
                                  ))}
                                {affected.ranges.length === 0 && (
                                  <span>Range details unavailable.</span>
                                )}
                              </div>
                            ))}
                            {advisory.references.map((reference) => (
                              <a
                                key={reference}
                                href={reference}
                                target="_blank"
                                rel="noreferrer"
                              >
                                {reference}
                              </a>
                            ))}
                            <p className="advisory-next-step">
                              Next step: review the published advisory and
                              compare its affected ranges with your use; follow
                              the upstream maintainer's guidance for any
                              confirmed fix.
                            </p>
                          </div>
                        ))}
                      </article>
                    ))}
                    <button
                      type="button"
                      className="button button-outline"
                      onClick={downloadAdvisoryResults}
                    >
                      Download this supplementary result JSON
                    </button>
                  </div>
                )}
              </section>

              <section
                hidden={activeTab !== "secrets"}
                id="secrets-panel"
                role="tabpanel"
                className="demo-panel"
                aria-labelledby="secrets-tab"
                tabIndex={0}
              >
                <div className="panel-intro">
                  <span className="panel-kicker">BROWSER ONLY · NO UPLOAD</span>
                  <h3>Browser-local secret quick scan</h3>
                  <p>
                    This is a limited browser-side pattern scan, not a Gitleaks
                    scan. For the comprehensive supported local secret scan, use
                    the BanglaSecure CLI with Gitleaks installed.
                  </p>
                </div>
                <div className="privacy-callout">
                  <strong>Local handling:</strong> pasted text and selected
                  files are analyzed in this browser tab only. Inputs are not
                  stored in browser storage or sent to the Worker. Clear removes
                  the current text and findings from page state.
                </div>
                <label htmlFor="secret-text">
                  Paste synthetic sample text or your own text (max 1 MiB)
                </label>
                <textarea
                  id="secret-text"
                  rows={7}
                  value={secretText}
                  onChange={(event) => {
                    setSecretText(event.target.value);
                    setSecretFindings(null);
                  }}
                  placeholder="Paste text to inspect locally…"
                  spellCheck={false}
                />
                <input
                  ref={secretInput}
                  className="visually-hidden"
                  type="file"
                  multiple
                  accept=".txt,.py,.js,.ts,.json,.yaml,.yml,.env,text/plain,application/json"
                  onChange={loadSecretFiles}
                  aria-label="Select local text files for browser-side analysis"
                />
                <div className="form-actions">
                  <button
                    className="button button-primary"
                    type="button"
                    onClick={runSecretScan}
                    disabled={
                      new TextEncoder().encode(secretText).byteLength >
                      MAX_SECRET_FILE_BYTES
                    }
                  >
                    Scan in this browser
                  </button>
                  <button
                    className="button button-outline"
                    type="button"
                    onClick={() => {
                      setSecretText(SYNTHETIC_SECRET_TEXT);
                      setSecretFindings(null);
                      setSecretStatus(
                        "Synthetic text loaded. Select scan to run local detectors.",
                      );
                    }}
                  >
                    Load synthetic input
                  </button>
                  <button
                    className="button button-outline"
                    type="button"
                    onClick={() => secretInput.current?.click()}
                  >
                    Choose local text files
                  </button>
                  <button
                    className="text-button"
                    type="button"
                    onClick={clearSecretScan}
                  >
                    Clear input and results
                  </button>
                </div>
                {new TextEncoder().encode(secretText).byteLength >
                  MAX_SECRET_FILE_BYTES && (
                  <p className="warning-text">Text exceeds the 1 MiB limit.</p>
                )}
                <p className="status-line" role="status" aria-live="polite">
                  {secretStatus || "No scan has run."}
                </p>
                {secretFindings && (
                  <div className="results-block" aria-live="polite">
                    <div className="notice notice-neutral">
                      <strong>
                        {secretFindings.length
                          ? `${secretFindings.length} pattern match(es)`
                          : "No supported pattern matched"}
                      </strong>
                      <p>
                        A no-match result does not prove that the text contains
                        no secrets. This limited detector set does not include
                        Gitleaks rules, entropy checks, or Git history.
                      </p>
                    </div>
                    {secretFindings.map((finding, index) => (
                      <article
                        className="secret-result"
                        key={`${finding.filename}-${finding.line}-${finding.category}-${index}`}
                      >
                        <span className="severity severity-unassessed">
                          UNASSESSED
                        </span>
                        <div>
                          <strong>{finding.category}</strong>
                          <p>
                            {finding.filename}:{finding.line} ·{" "}
                            {finding.evidence}
                          </p>
                          <p>{finding.explanation}</p>
                          <p>Next step: {finding.remediation}</p>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
                <p className="muted file-limits">
                  File limits: {MAX_SECRET_FILES} text files, 1 MiB per file, 3
                  MiB combined. Unsupported file content is not submitted
                  elsewhere.
                </p>
              </section>

              <section
                hidden={activeTab !== "web"}
                id="web-panel"
                role="tabpanel"
                className="demo-panel"
                aria-labelledby="web-tab"
                tabIndex={0}
              >
                <div className="panel-intro">
                  <span className="panel-kicker">
                    LOCAL PREPARATION · NO NETWORK REQUEST
                  </span>
                  <h3>Prepare a DNS ownership challenge</h3>
                  <p>
                    This browser workflow creates a local token using Web
                    Crypto. It does not publish DNS or assess a domain. A
                    matching TXT record proves record control only—not legal
                    authorisation for every test.
                  </p>
                </div>
                <form
                  onSubmit={makeChallenge}
                  className="form-actions challenge-form"
                >
                  <label htmlFor="challenge-domain">
                    Public hostname you own or are authorised to assess
                  </label>
                  <div className="inline-input">
                    <input
                      id="challenge-domain"
                      value={challengeDomain}
                      onChange={(event) =>
                        setChallengeDomain(event.target.value)
                      }
                      placeholder="example.org"
                      autoComplete="url"
                    />
                    <button className="button button-primary" type="submit">
                      Generate local token
                    </button>
                  </div>
                </form>
                {challengeError && (
                  <p className="error-text" role="alert">
                    {challengeError}
                  </p>
                )}
                {challenge && (
                  <div className="challenge-result">
                    <p className="notice notice-neutral">
                      No DNS lookup or website assessment has been performed.
                      Publish this TXT record, wait for propagation, then run
                      the CLI yourself.
                    </p>
                    <label>Record name</label>
                    <div className="copy-row">
                      <code>{challenge.recordName}</code>
                      <CopyButton value={challenge.recordName} />
                    </div>
                    <label>Record value</label>
                    <div className="copy-row">
                      <code>{challenge.token}</code>
                      <CopyButton value={challenge.token} />
                    </div>
                    <p>
                      Publish as:{" "}
                      <code>
                        {challenge.recordName} TXT "{challenge.token}"
                      </code>
                    </p>
                    <div className="command-box">
                      <div>
                        <span>WINDOWS POWERSHELL</span>
                        <CopyButton
                          value={challenge.powershell}
                          label="Copy command"
                        />
                      </div>
                      <code>{challenge.powershell}</code>
                    </div>
                    <div className="command-box">
                      <div>
                        <span>UNIX SHELL</span>
                        <CopyButton
                          value={challenge.shell}
                          label="Copy command"
                        />
                      </div>
                      <code>{challenge.shell}</code>
                    </div>
                    <p className="muted">
                      The real command verifies DNS ownership and requires{" "}
                      <code>--allow-network</code>; it uses the CLI’s address
                      validation and pinned HTTPS behavior.
                    </p>
                  </div>
                )}
                <div className="sample-area">
                  <h4>Synthetic website observation</h4>
                  <p>
                    This example is fabricated teaching data. No target was
                    assessed.
                  </p>
                  <button
                    className="button button-outline"
                    type="button"
                    onClick={() => setShowSyntheticWeb(!showSyntheticWeb)}
                    aria-expanded={showSyntheticWeb}
                  >
                    {showSyntheticWeb
                      ? "Hide synthetic example"
                      : "View synthetic example"}
                  </button>
                  {showSyntheticWeb && (
                    <FindingCard finding={SYNTHETIC_FINDING} />
                  )}
                </div>
              </section>
            </div>
          </div>
        </section>

        <section id="reports" className="section section-light">
          <div className="page-shell">
            <div className="section-heading">
              <div>
                <p className="eyebrow">LOCAL REPORT EXPLORER</p>
                <h2>Bring your report. Keep it here.</h2>
              </div>
              <p>
                Import JSON 1.0 or SARIF 2.1.0 produced by the CLI. Parsing,
                filtering, and rendering happen in the browser; this section
                makes no API request.
              </p>
            </div>
            <div className="report-workspace">
              <div className="report-controls">
                <div className="notice notice-warning">
                  <strong>
                    Reports may contain sensitive system metadata.
                  </strong>{" "}
                  Files are parsed locally, not uploaded or saved. Remove the
                  report when finished. Importing does not prove authenticity or
                  freshness.
                </div>
                <label htmlFor="report-file">
                  Choose a BanglaSecure JSON or SARIF report (maximum 2 MiB)
                </label>
                <input
                  ref={reportInput}
                  id="report-file"
                  type="file"
                  accept=".json,.sarif,application/json"
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (file) void readReport(file);
                  }}
                />
                <div className="sample-actions">
                  <span className="synthetic-tag">
                    SYNTHETIC EXAMPLES · NO SCAN OCCURRED
                  </span>
                  <button
                    type="button"
                    className="button button-outline"
                    onClick={() => loadSampleReport("json")}
                  >
                    View synthetic JSON example
                  </button>
                  <button
                    type="button"
                    className="button button-outline"
                    onClick={() => loadSampleReport("sarif")}
                  >
                    View synthetic SARIF example
                  </button>
                </div>
                {sampleReport && (
                  <details className="sample-source">
                    <summary>Inspect synthetic report source</summary>
                    <pre>
                      <code>{sampleReport}</code>
                    </pre>
                  </details>
                )}
                {reportError && (
                  <p role="alert" className="error-text">
                    {reportError}
                  </p>
                )}
                {importedReport && (
                  <button
                    className="button button-danger"
                    type="button"
                    onClick={removeReport}
                  >
                    Remove report and clear filters
                  </button>
                )}
              </div>
              {importedReport && (
                <div className="report-dashboard" aria-live="polite">
                  <div className="dashboard-title">
                    <div>
                      <span className="panel-kicker">
                        LOCALLY IMPORTED · NOT VERIFIED
                      </span>
                      <h3>{importedReport.source}</h3>
                    </div>
                    <span>{importedReport.findings.length} finding(s)</span>
                  </div>
                  <div className="severity-counts">
                    {SEVERITIES.map((severity) => (
                      <CountCard
                        key={severity}
                        label={severity}
                        value={
                          importedReport.findings.filter(
                            (finding) => finding.severity === severity,
                          ).length
                        }
                      />
                    ))}
                  </div>
                  <div className="filter-row">
                    <label>
                      Severity
                      <select
                        value={severityFilter}
                        onChange={(event) =>
                          setSeverityFilter(
                            event.target.value as ReportSeverity | "all",
                          )
                        }
                      >
                        <option value="all">All severities</option>
                        {SEVERITIES.map((severity) => (
                          <option value={severity} key={severity}>
                            {severity}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Category
                      <select
                        value={categoryFilter}
                        onChange={(event) =>
                          setCategoryFilter(event.target.value)
                        }
                      >
                        <option value="all">All categories</option>
                        {categories.map((category) => (
                          <option key={category} value={category}>
                            {category}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="search-field">
                      Search findings
                      <input
                        value={reportSearch}
                        onChange={(event) =>
                          setReportSearch(event.target.value)
                        }
                        placeholder="Title, summary, ID…"
                      />
                    </label>
                  </div>
                  <p className="muted">
                    Showing {filteredFindings.length} of{" "}
                    {importedReport.findings.length} findings. Unassessed
                    remains unassessed.
                  </p>
                  <div className="finding-list">
                    {filteredFindings.map((finding, index) => (
                      <FindingCard
                        key={`${finding.finding_id}-${index}`}
                        finding={finding}
                      />
                    ))}
                  </div>
                  {filteredFindings.length === 0 && (
                    <p className="empty-state">
                      No findings match these filters.
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>

        <section id="how-it-works" className="section architecture-section">
          <div className="page-shell">
            <div className="section-heading">
              <div>
                <p className="eyebrow">HOW IT WORKS</p>
                <h2>Different checks run in different places.</h2>
              </div>
              <p>
                The browser demo is not a remote wrapper around the Python CLI.
                Each data path is explicit.
              </p>
            </div>
            <div className="architecture-grid">
              <article>
                <span>01</span>
                <h3>Browser</h3>
                <p>
                  Requirement parsing, consent gating, local quick-pattern
                  scanning, DNS token generation, and imported-report parsing.
                </p>
                <strong>Inputs stay in page memory</strong>
              </article>
              <article>
                <span>02</span>
                <h3>Cloudflare Worker</h3>
                <p>
                  A single fixed OSV advisory route validates package/version
                  pairs, applies size/time limits, and returns validated
                  advisory metadata.
                </p>
                <strong>No arbitrary URL proxy or scan execution</strong>
              </article>
              <article>
                <span>03</span>
                <h3>Your computer</h3>
                <p>
                  The Python CLI runs pip-audit, Gitleaks, and authorised
                  DNS/HTTPS checks with their existing consent and safety
                  controls.
                </p>
                <strong>Full supported assessment lives here</strong>
              </article>
            </div>
            <div className="architecture-flow">
              <span>Browser: parsed pinned pairs</span>
              <span aria-hidden="true">→</span>
              <span>Same-origin Worker</span>
              <span aria-hidden="true">→</span>
              <span>Fixed OSV API</span>
            </div>
          </div>
        </section>

        <section id="docs" className="section section-light">
          <div className="page-shell">
            <div className="section-heading">
              <div>
                <p className="eyebrow">RUN THE REAL TOOLKIT</p>
                <h2>Quick start from the public source.</h2>
              </div>
              <p>
                No PyPI installation is documented here. Use the repository
                checkout and install the optional dependencies you need.
              </p>
            </div>
            <div className="quickstart-grid">
              <article className="quickstart-card">
                <h3>1 · Get the source</h3>
                <CodeSnippet
                  title="PowerShell"
                  code={
                    "git clone " +
                    REPOSITORY_URL +
                    "\ncd banglasecure-baseline\npy -3.12 -m venv .venv\n.\\.venv\\Scripts\\Activate.ps1"
                  }
                />
                <CodeSnippet
                  title="Unix shell"
                  code={
                    "git clone " +
                    REPOSITORY_URL +
                    "\ncd banglasecure-baseline\npython3.12 -m venv .venv\nsource .venv/bin/activate"
                  }
                />
              </article>
              <article className="quickstart-card">
                <h3>2 · Install required tools</h3>
                <CodeSnippet
                  title="PowerShell"
                  code={
                    'python -m pip install -e ".[security]"\ngitleaks version'
                  }
                />
                <p>
                  Install Gitleaks 8.19.0 or newer (before 9) separately from
                  its official releases, verify its published checksum, and
                  confirm the executable is on PATH. The Python extra installs
                  pip-audit.
                </p>
                <a
                  href="https://github.com/gitleaks/gitleaks/releases"
                  target="_blank"
                  rel="noreferrer"
                >
                  Gitleaks official releases ↗
                </a>
              </article>
              <article className="quickstart-card">
                <h3>3 · Run supported checks</h3>
                <CodeSnippet
                  title="Actual CLI commands"
                  code={
                    'banglasecure dependency-audit . --allow-advisory-network\nbanglasecure secret-scan . --include-git-history\nbanglasecure web-verification-token example.org\nbanglasecure web-check example.org --verification-token "<token>" --allow-network'
                  }
                />
                <p>
                  Dependency audit may send names and versions to advisory or
                  package-index services after consent. Web checks require
                  domain control evidence and separately target-authorised
                  network access.
                </p>
              </article>
              <article className="quickstart-card">
                <h3>4 · Keep reports for review</h3>
                <CodeSnippet
                  title="JSON and SARIF"
                  code={
                    "New-Item -ItemType Directory -Force reports\nbanglasecure secret-scan . --format json --output .\\reports\\secrets.json\nbanglasecure secret-scan . --format sarif --output .\\reports\\secrets.sarif"
                  }
                />
                <CodeSnippet
                  title="Unix shell"
                  code={
                    "mkdir -p reports\nbanglasecure secret-scan . --format json --output ./reports/secrets.json\nbanglasecure secret-scan . --format sarif --output ./reports/secrets.sarif"
                  }
                />
                <p>
                  The report directory must already exist and satisfy the CLI’s
                  local-path protections. Findings return a non-zero status;
                  scanner or report failures are distinct and must not be
                  interpreted as clean scans.
                </p>
                <p>
                  Exit codes: <code>0</code> means completed with no findings,{" "}
                  <code>1</code> means findings were reported, and{" "}
                  <code>2</code> means the assessment or report failed. A
                  scanner failure is never a clean result.
                </p>
              </article>
            </div>
            <p className="docs-links">
              <a
                href={`${REPOSITORY_URL}/blob/master/README.md`}
                target="_blank"
                rel="noreferrer"
              >
                Full CLI documentation on GitHub ↗
              </a>{" "}
              <a
                href={`${REPOSITORY_URL}/blob/master/LICENSE`}
                target="_blank"
                rel="noreferrer"
              >
                MIT License ↗
              </a>{" "}
              <a
                href={`${REPOSITORY_URL}/releases`}
                target="_blank"
                rel="noreferrer"
              >
                GitHub releases ↗
              </a>
            </p>
          </div>
        </section>

        <section id="privacy" className="section privacy-section">
          <div className="page-shell privacy-grid">
            <div>
              <p className="eyebrow">PRIVACY & LIMITATIONS</p>
              <h2>Know what leaves your device.</h2>
              <p className="privacy-lede">
                No account, tracking, analytics, AI provider, or server-side
                scan storage is part of this demo.
              </p>
            </div>
            <div className="privacy-list">
              <article>
                <span className="privacy-symbol">01</span>
                <div>
                  <h3>Dependency quick check</h3>
                  <p>
                    After explicit consent, only validated package names and
                    exact versions are sent through the same-origin Worker to
                    the fixed OSV API. The full manifest is parsed in your
                    browser and not uploaded. The CLI has its own
                    consent-controlled pip-audit flow.
                  </p>
                </div>
              </article>
              <article>
                <span className="privacy-symbol">02</span>
                <div>
                  <h3>Browser-local secret scan</h3>
                  <p>
                    Text and selected files are analyzed in the browser. The
                    Worker receives no scan text or file. The temporary input
                    remains in page memory until Clear, reload, or tab close.
                    Use the CLI/Gitleaks for its supported full scan.
                  </p>
                </div>
              </article>
              <article>
                <span className="privacy-symbol">03</span>
                <div>
                  <h3>Imported reports and tokens</h3>
                  <p>
                    Reports are parsed locally and never sent to the Worker.
                    Tokens are generated in memory and are not saved. Browser
                    memory cannot be guaranteed erased from the operating
                    system; close the tab and protect the device if the data is
                    sensitive.
                  </p>
                </div>
              </article>
              <article>
                <span className="privacy-symbol">04</span>
                <div>
                  <h3>Scope and limitations</h3>
                  <p>
                    These are selected baseline checks—not comprehensive
                    penetration testing, an exhaustive vulnerability inventory,
                    legal authorisation, or proof of security. Unsupported
                    manifest syntax and paginated responses are explicitly
                    marked incomplete.
                  </p>
                </div>
              </article>
            </div>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="page-shell footer-grid">
          <a className="brand footer-brand" href="#home">
            <span className="brand-mark" aria-hidden="true">
              B
            </span>
            <span>
              <strong>BanglaSecure</strong>
              <small>BASELINE TOOLKIT · v0.1.0</small>
            </span>
          </a>
          <p>
            Affordable security checks. Clear fixes. Safer systems.
            <br />A limited defensive baseline for practical learning and small
            teams.
          </p>
          <div>
            <a href={REPOSITORY_URL} target="_blank" rel="noreferrer">
              GitHub ↗
            </a>
            <a
              href={`${REPOSITORY_URL}/blob/master/LICENSE`}
              target="_blank"
              rel="noreferrer"
            >
              MIT License
            </a>
            <a href="#privacy">Privacy & limitations</a>
          </div>
        </div>
        <div className="page-shell footer-bottom">
          <span>BanglaSecure Baseline is open source.</span>
          <a href="#home">Back to top ↑</a>
        </div>
      </footer>
    </>
  );
}

function CodeSnippet({ title, code }: { title: string; code: string }) {
  return (
    <div className="code-snippet">
      <div>
        <span>{title}</span>
        <CopyButton value={code} label="Copy" />
      </div>
      <pre>
        <code>{code}</code>
      </pre>
    </div>
  );
}

export default App;
