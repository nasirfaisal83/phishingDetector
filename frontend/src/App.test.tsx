import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import App from "./App";
import * as api from "./api";
import type { ScanList, ScanResult } from "./types";

vi.mock("./api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./api")>();
  return {
    ...actual,
    uploadScan: vi.fn(),
    listScans: vi.fn(),
    getScan: vi.fn(),
  };
});

const uploadScan = vi.mocked(api.uploadScan);
const listScans = vi.mocked(api.listScans);
const getScan = vi.mocked(api.getScan);

function result(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    scan_id: "e1c23efb-2253-47b7-a097-d9500f8a60d1",
    request_id: "057adfc9-f723-4599-8a9d-e4ccb746237d",
    created_at: "2026-01-01T12:00:00Z",
    score: 70,
    verdict: "likely_phishing",
    verdict_label: "Likely phishing",
    guidance: "Avoid interacting and verify through a trusted channel.",
    rules_version: "1",
    findings: [
      {
        id: "SENDER_LOOKALIKE",
        category: "sender",
        points: 25,
        reason: "Sender differs from a trusted domain by one character.",
        evidence: ["examp1e[.]org resembles example[.]org"],
        count: 1,
      },
      {
        id: "LINK_IP",
        category: "links",
        points: 20,
        reason: "Link uses a numeric IP address instead of a domain name.",
        evidence: ["<img src=x onerror=alert(1)>"],
        count: 1,
      },
    ],
    breakdown: {
      categories: [
        { category: "sender", raw_points: 25, cap: 35, points: 25 },
        { category: "links", raw_points: 20, cap: 35, points: 20 },
      ],
      sum_after_caps: 45,
      total: 70,
      adjustments: [],
    },
    coverage: { links: "checked", sender: "checked" },
    reputation_status: "disabled",
    partial_coverage: false,
    history_saved: true,
    warnings: [],
    node_id: "node-a",
    duration_ms: 3,
    authentication: {
      status: "none",
      summary: "A text file has no signature to check.",
      signing_domain: null,
      aligned: false,
      test_key: false,
      provider_report: null,
    },
    trust_evidence: [],
    verification_gaps: [],
    ...overrides,
  };
}

const emptyList: ScanList = { items: [], limit: 20 };

function file(name = "high-risk.txt", content = "From: a@example.org\n\nact now") {
  return new File([content], name, { type: "text/plain" });
}

async function chooseAndSubmit(f = file()) {
  const user = userEvent.setup();
  await user.upload(screen.getByLabelText(/email file/i), f);
  await user.click(screen.getByRole("button", { name: /scan email/i }));
  return user;
}

beforeEach(() => {
  vi.resetAllMocks();
  listScans.mockResolvedValue(emptyList);
});

describe("upload and result", () => {
  it("shows the verdict in words, score, reasons, save status and request ID", async () => {
    uploadScan.mockResolvedValue(result());
    render(<App />);
    await chooseAndSubmit();
    const panel = await screen.findByRole("region", { name: /result/i });
    expect(within(panel).getAllByText(/Likely phishing · 70\/100/)[0]).toBeInTheDocument();
    expect(within(panel).getByText("+25")).toBeInTheDocument();
    expect(within(panel).getByText(/Sender differs from a trusted domain/)).toBeInTheDocument();
    expect(panel.querySelector(".save-status.saved")).toHaveTextContent("Saved to history.");
    expect(within(panel).getByText("057adfc9-f723-4599-8a9d-e4ccb746237d")).toBeInTheDocument();
  });

  it("renders evidence as inert text, never HTML or links", async () => {
    uploadScan.mockResolvedValue(result());
    const { container } = render(<App />);
    await chooseAndSubmit();
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelectorAll("a")).toHaveLength(0);
  });

  it("warns clearly when the scan was not saved", async () => {
    uploadScan.mockResolvedValue(
      result({
        history_saved: false,
        warnings: [
          {
            code: "history_write_failed",
            message: "The scan completed but was NOT saved to history.",
          },
        ],
      }),
    );
    render(<App />);
    await chooseAndSubmit();
    const panel = await screen.findByRole("region", { name: /result/i });
    expect(panel.querySelector(".save-status.unsaved")).toHaveTextContent(/Not saved to history/);
    expect(panel.querySelector(".save-status.saved")).toBeNull();
  });

  it("keeps the result visible when the history refresh fails", async () => {
    uploadScan.mockResolvedValue(result());
    listScans
      .mockResolvedValueOnce(emptyList)
      .mockRejectedValueOnce(
        new api.ApiError("Scan history is temporarily unavailable.", 503, "history_unavailable", "rid-1"),
      );
    render(<App />);
    await chooseAndSubmit();
    await screen.findByText(/History is temporarily unavailable/);
    expect(screen.getByRole("region", { name: /result/i })).toBeInTheDocument();
    expect(screen.getByText("rid-1")).toBeInTheDocument();
  });

  it("shows a readable error with request ID and retries the same file", async () => {
    uploadScan
      .mockRejectedValueOnce(new api.ApiError("File exceeds the 2048 KiB limit.", 413, "file_too_large", "rid-413"))
      .mockResolvedValueOnce(result());
    render(<App />);
    const user = await chooseAndSubmit();
    expect(await screen.findByText("File exceeds the 2048 KiB limit.")).toBeInTheDocument();
    expect(screen.getByText("rid-413")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /retry/i }));
    await screen.findByRole("region", { name: /result/i });
    expect(uploadScan).toHaveBeenCalledTimes(2);
  });

  it("prevents duplicate submission while a scan is running", async () => {
    let finish: (r: ScanResult) => void = () => {};
    uploadScan.mockImplementation(() => new Promise((resolve) => (finish = resolve)));
    render(<App />);
    const user = await chooseAndSubmit();
    const button = screen.getByRole("button", { name: /scanning/i });
    expect(button).toBeDisabled();
    await user.click(button);
    expect(uploadScan).toHaveBeenCalledTimes(1);
    finish(result());
    await screen.findByRole("region", { name: /result/i });
  });

  it("rejects unsupported files before uploading", async () => {
    render(<App />);
    const user = userEvent.setup({ applyAccept: false });
    await user.upload(screen.getByLabelText(/email file/i), file("mail.pdf"));
    expect(screen.getByRole("alert")).toHaveTextContent(/\.txt or \.eml/);
    expect(screen.getByRole("button", { name: /scan email/i })).toBeDisabled();
  });

  it("reset clears the result", async () => {
    uploadScan.mockResolvedValue(result());
    render(<App />);
    const user = await chooseAndSubmit();
    await screen.findByRole("region", { name: /result/i });
    await user.click(screen.getByRole("button", { name: /reset/i }));
    expect(screen.queryByRole("region", { name: /result/i })).not.toBeInTheDocument();
  });
});

describe("history", () => {
  it("distinguishes empty history from unavailable history", async () => {
    render(<App />);
    expect(await screen.findByText(/No saved scans yet/)).toBeInTheDocument();
  });

  it("shows an unavailable state with retry", async () => {
    listScans.mockRejectedValueOnce(new api.ApiError("Scan history is temporarily unavailable.", 503, "x", null));
    listScans.mockResolvedValueOnce(emptyList);
    render(<App />);
    expect(await screen.findByText(/History is temporarily unavailable/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: /try again/i }));
    await waitFor(() => expect(screen.getByText(/No saved scans yet/)).toBeInTheDocument());
  });

  it("lists time, verdict and score and opens details", async () => {
    listScans.mockResolvedValue({
      items: [
        {
          scan_id: "s1",
          created_at: "2026-01-01T12:00:00Z",
          score: 25,
          verdict: "suspicious",
          rules_version: "1",
          reputation_status: "disabled",
          node_id: "node-b",
        },
      ],
      limit: 20,
    });
    getScan.mockResolvedValue({
      ...result({ score: 25, verdict: "suspicious" }),
      scan_id: "s1",
      input_format: "txt",
      warning_codes: [],
      node_id: "node-b",
      auth_status: "disabled",
    });
    render(<App />);
    expect(await screen.findByText(/Suspicious · 25\/100/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "Details" }));
    expect(await screen.findByText(/served by node-b/)).toBeInTheDocument();
    expect(getScan).toHaveBeenCalledWith("s1");
  });
});

describe("verified safe", () => {
  it("shows the green verdict and the evidence behind it", async () => {
    listScans.mockResolvedValue(emptyList);
    uploadScan.mockResolvedValue(
      result({
        score: 0,
        verdict: "verified_safe",
        verdict_label: "Verified safe",
        findings: [],
        authentication: {
          status: "verified",
          summary: "DKIM signature from northwindbank[.]example verified by this scanner; it matches the From address.",
          signing_domain: "northwindbank[.]example",
          aligned: true,
          test_key: true,
          provider_report: null,
        },
        trust_evidence: ["The sender northwindbank[.]example is on the trusted list.", "The message has no links."],
      }),
    );
    render(<App />);
    await chooseAndSubmit(file("verified.eml"));
    const panel = await screen.findByRole("region", { name: /result/i });
    expect(within(panel).getByText(/Verified safe · 0\/100/)).toBeInTheDocument();
    expect(within(panel).getByRole("heading", { name: /why it is verified safe/i })).toBeInTheDocument();
    expect(within(panel).getByText(/is on the trusted list/)).toBeInTheDocument();
    expect(within(panel).getByText(/Sender check: verified/)).toBeInTheDocument();
    expect(within(panel).getByText(/synthetic test key/)).toBeInTheDocument();
    expect(within(panel).queryByRole("link")).toBeNull();
  });

  it("explains why a clean email is not verified safe", async () => {
    listScans.mockResolvedValue(emptyList);
    uploadScan.mockResolvedValue(
      result({
        score: 0,
        verdict: "low_risk",
        verdict_label: "Low risk",
        findings: [],
        verification_gaps: ["The sender could not be verified. The message has no DKIM signature."],
      }),
    );
    render(<App />);
    await chooseAndSubmit();
    const panel = await screen.findByRole("region", { name: /result/i });
    expect(
      within(panel).getByRole("heading", {
        name: /why it is not verified safe/i,
      }),
    ).toBeInTheDocument();
    expect(within(panel).getByText(/has no DKIM signature/)).toBeInTheDocument();
    expect(
      within(panel).queryByRole("heading", {
        name: /why it is verified safe/i,
      }),
    ).toBeNull();
  });
});
