import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, listScans, uploadScan } from "./api";
import { HistoryList, type HistoryState } from "./components/HistoryList";
import { ResultPanel } from "./components/ResultPanel";
import { UploadForm } from "./components/UploadForm";
import type { ScanResult } from "./types";

interface ScanError {
  message: string;
  requestId: string | null;
  file: File;
}

export default function App() {
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scanError, setScanError] = useState<ScanError | null>(null);
  const [history, setHistory] = useState<HistoryState>({ kind: "loading" });
  const inFlight = useRef(false);

  const refreshHistory = useCallback(async () => {
    setHistory({ kind: "loading" });
    try {
      const list = await listScans(20);
      setHistory({ kind: "ready", items: list.items });
    } catch (err) {
      const e = err instanceof ApiError ? err : null;
      setHistory({
        kind: "unavailable",
        message: e?.message ?? "History could not be loaded.",
        requestId: e?.requestId ?? null,
      });
    }
  }, []);

  useEffect(() => {
    void refreshHistory();
  }, [refreshHistory]);

  async function scan(file: File) {
    if (inFlight.current) return; // guard against double submission
    inFlight.current = true;
    setBusy(true);
    setProgress(0);
    setScanError(null);
    try {
      const scanned = await uploadScan(file, setProgress);
      setResult(scanned);
    } catch (err) {
      const e = err instanceof ApiError ? err : null;
      setScanError({
        message: e?.message ?? "The scan failed.",
        requestId: e?.requestId ?? null,
        file,
      });
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
    // Refresh history separately: a history failure must never hide a successful scan result.
    void refreshHistory();
  }

  function reset() {
    setResult(null);
    setScanError(null);
    setProgress(0);
  }

  return (
    <div className="page">
      <header className="masthead">
        <h1>Email Phishing Detector</h1>
        <p>Upload a synthetic email to see how suspicious it looks and why. Links and attachments are never opened.</p>
      </header>
      <main className="layout">
        <div className="column">
          <UploadForm busy={busy} progress={progress} onSubmit={scan} onReset={reset} />
          {scanError && (
            <div className="card error" role="alert">
              <h2>Scan failed</h2>
              <p>{scanError.message}</p>
              {scanError.requestId && (
                <p className="muted">
                  Request ID <code>{scanError.requestId}</code>
                </p>
              )}
              <button type="button" onClick={() => scan(scanError.file)} disabled={busy}>
                Retry
              </button>
            </div>
          )}
          {result && <ResultPanel result={result} />}
        </div>
        <div className="column">
          <HistoryList state={history} onRefresh={refreshHistory} />
        </div>
      </main>
    </div>
  );
}
