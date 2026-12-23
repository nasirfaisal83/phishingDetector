import type { Authentication, Finding, ScoreBreakdown, ScanResult, Verdict } from "../types";
import { VERDICT_LABEL } from "../types";

// "Low risk" is deliberately neutral: only "Verified safe" (positive evidence) gets the green check.
const VERDICT_ICON: Record<Verdict, string> = {
  verified_safe: "✓",
  low_risk: "○",
  suspicious: "!",
  likely_phishing: "✕",
};

export function VerdictBadge({ verdict, score }: { verdict: Verdict; score: number }) {
  return (
    <span className={`badge badge-${verdict}`}>
      <span aria-hidden="true">{VERDICT_ICON[verdict]}</span> {VERDICT_LABEL[verdict]} · {score}/100
    </span>
  );
}

export function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) return <p className="muted">No indicators matched.</p>;
  return (
    <ul className="findings">
      {findings.map((f) => (
        <li key={f.id}>
          <span className="points">+{f.points}</span>
          <div>
            <p>
              <strong>{f.reason}</strong>
            </p>
            <p className="meta">
              <code>{f.id}</code> · {f.category}
              {f.count > 1 ? ` · seen ${f.count}×, counted once` : ""}
            </p>
            {f.evidence.length > 0 && (
              <ul className="evidence">
                {f.evidence.map((item) => (
                  // Plain text only. Evidence is defanged on the server and never rendered as HTML or links.
                  <li key={item}>{item}</li>
                ))}
              </ul>
            )}
          </div>
        </li>
      ))}
    </ul>
  );
}

export function BreakdownTable({ breakdown }: { breakdown: ScoreBreakdown }) {
  return (
    <>
      <table className="breakdown">
        <caption>How the score adds up</caption>
        <thead>
          <tr>
            <th scope="col">Category</th>
            <th scope="col">Raw</th>
            <th scope="col">Cap</th>
            <th scope="col">Counted</th>
          </tr>
        </thead>
        <tbody>
          {breakdown.categories.map((c) => (
            <tr key={c.category}>
              <th scope="row">{c.category}</th>
              <td>{c.raw_points}</td>
              <td>{c.cap}</td>
              <td>{c.points}</td>
            </tr>
          ))}
        </tbody>
        <tfoot>
          <tr>
            <th scope="row">Total</th>
            <td colSpan={2} />
            <td>{breakdown.total} / 100</td>
          </tr>
        </tfoot>
      </table>
      {breakdown.adjustments.length > 0 && (
        <ul className="adjustments">
          {breakdown.adjustments.map((a) => (
            <li key={a}>Note: {a}</li>
          ))}
        </ul>
      )}
    </>
  );
}

export function SenderCheck({ auth }: { auth: Authentication }) {
  return (
    <div className={`sender-check auth-${auth.status}`}>
      <p>
        <strong>Sender check: {auth.status}.</strong> {auth.summary}
      </p>
      {auth.provider_report && <p className="meta">Mail provider: {auth.provider_report}</p>}
      {auth.test_key && (
        <p className="meta">Verified with a synthetic test key for the reserved demo domain, not real DNS.</p>
      )}
    </div>
  );
}

export function ResultPanel({ result }: { result: ScanResult }) {
  const unsaved = !result.history_saved;
  return (
    <section className={`card result result-${result.verdict}`} aria-labelledby="result-title" aria-live="polite">
      <h2 id="result-title">Result</h2>
      <p className="verdict-line">
        <VerdictBadge verdict={result.verdict} score={result.score} />
      </p>
      <p className="guidance">{result.guidance}</p>

      {unsaved ? (
        <p className="save-status unsaved" role="alert">
          <span aria-hidden="true">⚠</span> Not saved to history. The result above is complete, but this scan will not
          appear in recent scans.
        </p>
      ) : (
        <p className="save-status saved">
          <span aria-hidden="true">✓</span> Saved to history.
        </p>
      )}

      {result.verdict === "verified_safe" && result.trust_evidence.length > 0 && (
        <>
          <h3>Why it is verified safe</h3>
          <ul className="trust-evidence">
            {result.trust_evidence.map((item) => (
              <li key={item}>
                <span aria-hidden="true">✓</span> {item}
              </li>
            ))}
          </ul>
        </>
      )}
      {result.verdict !== "verified_safe" && result.verification_gaps.length > 0 && (
        <>
          <h3>Why it is not verified safe</h3>
          <ul className="verification-gaps">
            {result.verification_gaps.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </>
      )}

      {result.authentication && <SenderCheck auth={result.authentication} />}

      <h3>Reasons</h3>
      <FindingsList findings={result.findings} />

      <BreakdownTable breakdown={result.breakdown} />

      <h3>Coverage</h3>
      <dl className="coverage">
        {Object.entries(result.coverage).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
      {result.partial_coverage && (
        <p className="warning">Some content was skipped by safety limits. Treat this result as incomplete.</p>
      )}

      {result.warnings.length > 0 && (
        <>
          <h3>Warnings</h3>
          <ul className="warnings">
            {result.warnings.map((w) => (
              <li key={w.code}>
                <code>{w.code}</code> {w.message}
              </li>
            ))}
          </ul>
        </>
      )}

      <p className="fineprint">
        The score summarizes rule matches. It is not a probability, and a low score does not prove an email is safe.
        "Verified safe" means the sender is proven and trusted and nothing in the message leads elsewhere; it is not a
        guarantee, because a trusted account can be compromised. Rules v{result.rules_version} · served by{" "}
        {result.node_id} · request ID <code className="request-id">{result.request_id}</code>
      </p>
    </section>
  );
}
