import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../../src/App";

const noAdvisories = {
  status: "complete",
  dependencies: [
    {
      name: "requests",
      version: "2.31.0",
      status: "complete",
      advisories: [],
    },
  ],
};

function installFetch(response: Response) {
  const fetchMock = vi.fn().mockResolvedValue(response);
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn());
});

describe("website navigation and guided workflows", () => {
  it("renders project sections and real repository navigation", () => {
    render(<App />);
    expect(
      screen.getByRole("heading", { name: /practical security checks/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Primary" })).toHaveAttribute(
      "id",
      "primary-navigation",
    );
    expect(
      screen.getByRole("link", { name: /github repository/i }),
    ).toHaveAttribute(
      "href",
      "https://github.com/sabbir-glitch/banglasecure-baseline",
    );
    expect(
      screen.getByRole("heading", { name: /three focused checks/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Run BanglaSecure locally" }),
    ).toHaveAttribute("href", "#docs");
    expect(
      screen.getByRole("complementary", {
        name: "Synthetic CLI example; no scan was run",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: /bring your report/i }),
    ).toBeInTheDocument();
  });

  it("toggles the responsive navigation accessibly", async () => {
    const user = userEvent.setup();
    render(<App />);
    const toggle = screen.getByRole("button", { name: "Menu" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await user.click(toggle);
    expect(screen.getByRole("button", { name: "Close menu" })).toHaveAttribute(
      "aria-expanded",
      "true",
    );
    const navigation = screen.getByRole("navigation", { name: "Primary" });
    await user.click(
      within(navigation).getByRole("link", { name: "Interactive Demo" }),
    );
    expect(screen.getByRole("button", { name: "Menu" })).toHaveAttribute(
      "aria-expanded",
      "false",
    );
  });

  it("supports roving tab focus, wrapping, Home, End, and panel relationships", async () => {
    const user = userEvent.setup();
    render(<App />);
    const tabs = screen.getAllByRole("tab");

    const expectSelectedTab = (selectedIndex: number) => {
      tabs.forEach((tab, index) => {
        expect(tab).toHaveAttribute(
          "aria-selected",
          index === selectedIndex ? "true" : "false",
        );
        expect(tab).toHaveAttribute(
          "tabindex",
          index === selectedIndex ? "0" : "-1",
        );
        const panel = document.getElementById(
          tab.getAttribute("aria-controls") ?? "",
        );
        expect(panel).not.toBeNull();
        expect(panel).toHaveAttribute("aria-labelledby", tab.id);
        if (index === selectedIndex) expect(panel).toBeVisible();
        else expect(panel).not.toBeVisible();
      });
      expect(tabs[selectedIndex]).toHaveFocus();
    };

    await user.click(tabs[0]);
    expectSelectedTab(0);
    await user.keyboard("{ArrowRight}");
    expectSelectedTab(1);
    await user.keyboard("{ArrowRight}");
    expectSelectedTab(2);
    await user.keyboard("{ArrowRight}");
    expectSelectedTab(0);
    await user.keyboard("{ArrowLeft}");
    expectSelectedTab(2);
    await user.keyboard("{Home}");
    expectSelectedTab(0);
    await user.keyboard("{End}");
    expectSelectedTab(2);
  });

  it("requires an explicit action and sends only parsed package/version pairs", async () => {
    const user = userEvent.setup();
    const fetchMock = installFetch(jsonResponse(noAdvisories));
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "# keep comment local\nrequests==2.31.0\nDjango>=4.0\n",
    );
    expect(fetchMock).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/dependency-advisories",
      expect.objectContaining({
        method: "POST",
        cache: "no-store",
        body: JSON.stringify({
          dependencies: [{ name: "requests", version: "2.31.0" }],
        }),
      }),
    );
    expect(screen.getByText(/1 unsupported line/i)).toBeInTheDocument();
    expect(await screen.findByRole("status")).toHaveTextContent(
      /partially completed/i,
    );
  });

  it("reports a completed no-match result only for supported exact pins", async () => {
    const user = userEvent.setup();
    installFetch(jsonResponse(noAdvisories));
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "requests==2.31.0",
    );
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      /completed with no matching advisories/i,
    );
  });

  it("renders matching advisory metadata without inventing severity", async () => {
    const user = userEvent.setup();
    installFetch(
      jsonResponse({
        status: "complete",
        dependencies: [
          {
            name: "requests",
            version: "2.31.0",
            status: "complete",
            advisories: [
              {
                id: "PYSEC-2026-100",
                aliases: [],
                summary: null,
                published: null,
                modified: null,
                severities: [],
                affected: [],
                references: [],
              },
            ],
          },
        ],
      }),
    );
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "requests==2.31.0",
    );
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    expect(await screen.findByText("PYSEC-2026-100")).toBeInTheDocument();
    expect(await screen.findByRole("status")).toHaveTextContent(
      /completed with matching advisories/i,
    );
    expect(
      screen.getByText(/summary unavailable from osv/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/CVSS|critical|high|medium/i),
    ).not.toBeInTheDocument();
  });

  it("reports an aborted advisory request as a timeout, not a clean result", async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .fn()
      .mockRejectedValue(new DOMException("Aborted", "AbortError"));
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "requests==2.31.0",
    );
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      /advisory request timed out/i,
    );
    expect(
      screen.queryByText(/completed with no matching advisories/i),
    ).not.toBeInTheDocument();
  });

  it("does not send unsupported-only manifests and reports incomplete scope", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "requests>=2.0",
    );
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(/no supported pinned dependencies/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/unsupported line/i)).toBeInTheDocument();
  });

  it("shows API failure without claiming a clean check", async () => {
    const user = userEvent.setup();
    installFetch(
      jsonResponse(
        {
          error: {
            code: "upstream_unavailable",
            message: "Advisory lookup unavailable.",
          },
        },
        502,
      ),
    );
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "requests==2.31.0",
    );
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    expect(
      await screen.findByText(
        /failed to complete: advisory lookup unavailable/i,
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/completed with no matching advisories/i),
    ).not.toBeInTheDocument();
  });

  it("rejects malformed successful API output", async () => {
    const user = userEvent.setup();
    installFetch(
      jsonResponse({
        status: "complete",
        dependencies: [{ name: {}, advisories: [] }],
      }),
    );
    render(<App />);
    await user.type(
      screen.getByLabelText(/requirements-style manifest/i),
      "requests==2.31.0",
    );
    await user.click(screen.getByRole("button", { name: "Agree & check OSV" }));
    expect(
      await screen.findByText(/unsupported response/i),
    ).toBeInTheDocument();
  });

  it("loads example requirements without silently running a live lookup", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await user.click(
      screen.getByRole("button", { name: "Load synthetic input" }),
    );
    expect(
      (
        screen.getByLabelText(
          /requirements-style manifest/i,
        ) as HTMLTextAreaElement
      ).value,
    ).toContain("Django==4.2.0");
    expect(screen.getByText(/synthetic manifest loaded/i)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("analyzes secret-like pasted text locally and clear removes it", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await user.click(
      screen.getByRole("tab", { name: "Browser-local secrets" }),
    );
    const secret = "ghp_SYNTHETICDEMOONLY1234567890123456789012";
    await user.type(
      screen.getByLabelText(/paste synthetic sample text/i),
      `TOKEN=${secret}`,
    );
    await user.click(
      screen.getByRole("button", { name: "Scan in this browser" }),
    );
    expect(await screen.findByText(/pattern match/i)).toBeInTheDocument();
    expect(
      screen.getByText(/\[credential-like value redacted\]/),
    ).toBeInTheDocument();
    expect(screen.queryByText(secret)).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", { name: /clear input and results/i }),
    );
    expect(screen.getByLabelText(/paste synthetic sample text/i)).toHaveValue(
      "",
    );
    expect(
      screen.queryByText(/\[credential-like value redacted\]/),
    ).not.toBeInTheDocument();
  });

  it("loads a local file into the browser scanner without a network request", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await user.click(
      screen.getByRole("tab", { name: "Browser-local secrets" }),
    );
    const file = new File(
      ["password=synthetic-value-123456789"],
      "sample.txt",
      { type: "text/plain" },
    );
    await user.upload(
      screen.getByLabelText(
        "Select local text files for browser-side analysis",
      ),
      file,
    );
    expect(
      await screen.findByText("Credential assignment"),
    ).toBeInTheDocument();
    expect(screen.getByText(/sample\.txt:1/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("generates the CLI-compatible DNS challenge without performing an assessment", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole("tab", { name: "Authorised web setup" }));
    await user.type(
      screen.getByLabelText(/public hostname you own/i),
      "example.org",
    );
    await user.click(
      screen.getByRole("button", { name: "Generate local token" }),
    );
    expect(
      await screen.findByText("_banglasecure-verification.example.org"),
    ).toBeInTheDocument();
    const commands = screen.getAllByText(/banglasecure web-check example\.org/);
    expect(
      commands.some(
        (command) =>
          command.textContent?.includes("--verification-token") &&
          command.textContent.includes("--allow-network"),
      ),
    ).toBe(true);
    expect(
      screen.getByText(
        /no dns lookup or website assessment has been performed/i,
      ),
    ).toBeInTheDocument();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("labels the sample website output as synthetic", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole("tab", { name: "Authorised web setup" }));
    await user.click(
      screen.getByRole("button", { name: "View synthetic example" }),
    );
    expect(screen.getByText(/fabricated teaching data/i)).toBeInTheDocument();
    expect(
      screen.getByText(/not produced by assessing a real website/i),
    ).toBeInTheDocument();
  });

  it("loads synthetic report examples only after selection and marks them", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await user.click(
      screen.getByRole("button", { name: "View synthetic JSON example" }),
    );
    expect(
      screen.getByText(/synthetic examples · no scan occurred/i),
    ).toBeInTheDocument();
    expect(screen.getAllByText("unassessed").length).toBeGreaterThan(1);
    expect(fetchMock).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", { name: "Remove report and clear filters" }),
    );
    expect(
      screen.queryByText(/locally imported · not verified/i),
    ).not.toBeInTheDocument();
  });

  it("imports valid local JSON and SARIF files and filters actual findings", async () => {
    const user = userEvent.setup();
    render(<App />);
    const jsonFile = new File(
      [
        JSON.stringify({
          schema_version: "1.0",
          tool: "BanglaSecure Baseline",
          format: "banglasecure-json",
          findings: [
            {
              finding_id: "SAFE-1",
              title: "HTML-like <script> text stays inert",
              severity: "high",
              category: "secret",
              summary_en: "Summary",
              summary_bn: "সারাংশ",
              safe_evidence: "Redacted",
              impact_en: "Impact",
              impact_bn: "প্রভাব",
              remediation_en: "Fix",
              remediation_bn: "ঠিক করুন",
              references: [],
              location: "src/app.py:2",
            },
            {
              finding_id: "DEP-2",
              title: "Dependency note",
              severity: "unassessed",
              category: "dependency",
              summary_en: "Second",
              summary_bn: "",
              safe_evidence: "Evidence",
              impact_en: "Impact",
              impact_bn: "",
              remediation_en: "Review",
              remediation_bn: "",
              references: [],
              location: null,
            },
          ],
        }),
      ],
      "report.json",
      { type: "application/json" },
    );
    await user.upload(
      screen.getByLabelText(/choose a banglasecure json or sarif report/i),
      jsonFile,
    );
    expect(
      await screen.findByText("BanglaSecure JSON 1.0"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("HTML-like <script> text stays inert"),
    ).toBeInTheDocument();
    expect(screen.queryByRole("script")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Severity"), "unassessed");
    expect(
      screen.queryByText("HTML-like <script> text stays inert"),
    ).not.toBeInTheDocument();
    expect(screen.getByText("Dependency note")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Category"), "dependency");
    await user.type(screen.getByLabelText(/search findings/i), "Dependency");
    expect(screen.getByText(/showing 1 of 2 findings/i)).toBeInTheDocument();

    const sarifFile = new File(
      [
        JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: "BanglaSecure Baseline", rules: [] } },
              results: [
                {
                  ruleId: "DEMO",
                  properties: {
                    finding_id: "DEMO",
                    title: "SARIF local",
                    severity: "info",
                    category: "web-configuration",
                    summary_en: "Summary",
                    summary_bn: "",
                    safe_evidence: "Safe",
                    impact_en: "Impact",
                    impact_bn: "",
                    remediation_en: "Review",
                    remediation_bn: "",
                    references: [],
                    location: null,
                  },
                },
              ],
            },
          ],
        }),
      ],
      "result.sarif",
      { type: "application/json" },
    );
    await user.upload(
      screen.getByLabelText(/choose a banglasecure json or sarif report/i),
      sarifFile,
    );
    expect(await screen.findByText("SARIF 2.1.0")).toBeInTheDocument();
    expect(screen.getByText("SARIF local")).toBeInTheDocument();
  });

  it("reports an invalid local report instead of showing an empty dashboard", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.upload(
      screen.getByLabelText(/choose a banglasecure json or sarif report/i),
      new File(['{"format":"unknown"}'], "bad.json", {
        type: "application/json",
      }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /unsupported report format/i,
    );
    expect(screen.queryByText(/locally imported/i)).not.toBeInTheDocument();
  });

  it("does not persist report or local scan data into browser storage", async () => {
    const user = userEvent.setup();
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    render(<App />);
    await user.click(
      screen.getByRole("tab", { name: "Browser-local secrets" }),
    );
    await user.type(
      screen.getByLabelText(/paste synthetic sample text/i),
      "local only text",
    );
    await user.click(
      screen.getByRole("button", { name: "Scan in this browser" }),
    );
    expect(storageSpy).not.toHaveBeenCalled();
  });
});
