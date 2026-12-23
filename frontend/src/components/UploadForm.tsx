import { type FormEvent, useRef, useState } from "react";

export const MAX_BYTES = 2 * 1024 * 1024;
const ALLOWED = [".txt", ".eml"];

interface Props {
  busy: boolean;
  progress: number;
  onSubmit: (file: File) => void;
  onReset: () => void;
}

export function UploadForm({ busy, progress, onSubmit, onReset }: Props) {
  const [file, setFile] = useState<File | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  function choose(selected: File | null) {
    setProblem(null);
    setFile(selected);
    if (!selected) return;
    const lower = selected.name.toLowerCase();
    if (!ALLOWED.some((ext) => lower.endsWith(ext))) {
      setProblem("Choose a .txt or .eml file.");
    } else if (selected.size === 0) {
      setProblem("That file is empty.");
    } else if (selected.size > MAX_BYTES) {
      setProblem("That file is larger than 2 MiB.");
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !file || problem) return; // duplicate-submit guard
    onSubmit(file);
  }

  function reset() {
    setFile(null);
    setProblem(null);
    if (inputRef.current) inputRef.current.value = "";
    onReset();
  }

  return (
    <form className="card upload" onSubmit={submit} aria-busy={busy}>
      <h2>Scan an email</h2>
      <p className="notice" role="note">
        <strong>Synthetic data only.</strong> Do not upload real messages, passwords or personal information.
      </p>
      <label htmlFor="email-file" className="field-label">
        Email file <span className="hint">(.txt or .eml, up to 2 MiB)</span>
      </label>
      <input
        id="email-file"
        ref={inputRef}
        type="file"
        accept=".txt,.eml,text/plain,message/rfc822"
        disabled={busy}
        onChange={(e) => choose(e.target.files?.[0] ?? null)}
        aria-describedby={problem ? "file-problem" : undefined}
      />
      {problem && (
        <p id="file-problem" className="field-error" role="alert">
          {problem}
        </p>
      )}
      <div className="actions">
        <button type="submit" disabled={busy || !file || !!problem}>
          {busy ? "Scanning…" : "Scan email"}
        </button>
        <button type="button" className="secondary" onClick={reset} disabled={busy}>
          Reset
        </button>
      </div>
      {busy && (
        <div className="progress">
          <label htmlFor="upload-progress">Uploading and analyzing</label>
          <progress id="upload-progress" max={1} value={progress < 1 ? progress : undefined} />
        </div>
      )}
    </form>
  );
}
