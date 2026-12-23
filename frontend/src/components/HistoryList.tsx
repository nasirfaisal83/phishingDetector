import { useState } from "react";

import { ApiError, getScan } from "../api";
import type { ScanDetail, ScanSummary } from "../types";
import { BreakdownTable, FindingsList, VerdictBadge } from "./ResultPanel";

export type HistoryState =
  | { kind: "loading" }
  | { kind: "ready"; items: ScanSummary[] }
  | { kind: "unavailable"; message: string; requestId: string | null };

interface Props {
  state: HistoryState;
  onRefresh: () => void;
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export function HistoryList({ state, onRefresh }: Props) {
  const [openId, setOpenId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  async function toggle(scanId: string) {
    if (openId === scanId) {
      setOpenId(null);
      return;
    }
    setOpenId(scanId);
    setDetail(null);
    setDetailError(null);
    try {
      setDetail(await getScan(scanId));
    } catch (err) {
      setDetailError(err instanceof ApiError ? err.message : "Could not load details.");
    }
  }

  return (
    <section className="card history" aria-labelledby="history-title">
      <div className="history-head">
        <h2 id="history-title">Recent scans</h2>
        <button type="button" className="secondary" onClick={onRefresh} disabled={state.kind === "loading"}>
          Refresh
        </button>
      </div>

      {state.kind === "loading" && <p className="muted">Loading history…</p>}

      {state.kind === "unavailable" && (
        <div className="unavailable" role="status">
          <p>
            <strong>History is temporarily unavailable.</strong> This is not the same as having no scans; new scans
            still work.
          </p>
          <p className="muted">
            {state.message}
            {state.requestId && (
              <>
                {" "}
                Request ID <code>{state.requestId}</code>
              </>
            )}
          </p>
          <button type="button" onClick={onRefresh}>
            Try again
          </button>
        </div>
      )}

      {state.kind === "ready" && state.items.length === 0 && (
        <p className="muted">No saved scans yet. Scans you upload here will appear in this list.</p>
      )}

      {state.kind === "ready" && state.items.length > 0 && (
        <ul className="history-items">
          {state.items.map((item) => (
            <li key={item.scan_id}>
              <div className="history-row">
                <time dateTime={item.created_at}>{formatTime(item.created_at)}</time>
                <VerdictBadge verdict={item.verdict} score={item.score} />
                <button
                  type="button"
                  className="link"
                  aria-expanded={openId === item.scan_id}
                  aria-controls={`detail-${item.scan_id}`}
                  onClick={() => toggle(item.scan_id)}
                >
                  {openId === item.scan_id ? "Hide details" : "Details"}
                </button>
              </div>
              {openId === item.scan_id && (
                <div id={`detail-${item.scan_id}`} className="history-detail">
                  {detailError && <p className="field-error">{detailError}</p>}
                  {!detail && !detailError && <p className="muted">Loading…</p>}
                  {detail && (
                    <>
                      <FindingsList findings={detail.findings} />
                      <BreakdownTable breakdown={detail.breakdown} />
                      <p className="fineprint">
                        Scan <code>{detail.scan_id}</code> · served by {detail.node_id} · rules v{detail.rules_version}{" "}
                        · sender check {detail.auth_status}
                      </p>
                    </>
                  )}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
