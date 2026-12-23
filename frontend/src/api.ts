import type { ApiErrorBody, ScanDetail, ScanList, ScanResult } from "./types";

/** An error the UI can show: a safe message plus the server request ID for log lookup. */
export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public code: string,
    public requestId: string | null,
  ) {
    super(message);
  }
}

async function toApiError(response: Response): Promise<ApiError> {
  const requestId = response.headers.get("X-Request-ID");
  try {
    const body = (await response.json()) as ApiErrorBody;
    return new ApiError(body.error.message, response.status, body.error.code, body.error.request_id ?? requestId);
  } catch {
    return new ApiError(`Request failed (HTTP ${response.status}).`, response.status, "http_error", requestId);
  }
}

/** Upload with progress. Uses XHR because fetch cannot report upload progress. Same-origin path only. */
export function uploadScan(
  file: File,
  onProgress: (fraction: number) => void,
  signal?: AbortSignal,
): Promise<ScanResult> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/scans");
    xhr.responseType = "text";
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(event.loaded / event.total);
    };
    xhr.onload = () => {
      const requestId = xhr.getResponseHeader("X-Request-ID");
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        /* handled below */
      }
      if (xhr.status === 200 && body) {
        resolve(body as ScanResult);
        return;
      }
      const err = (body as ApiErrorBody | null)?.error;
      reject(
        new ApiError(
          err?.message ?? `Upload failed (HTTP ${xhr.status}).`,
          xhr.status,
          err?.code ?? "http_error",
          err?.request_id ?? requestId,
        ),
      );
    };
    xhr.onerror = () => reject(new ApiError("Network error: the service could not be reached.", 0, "network", null));
    xhr.ontimeout = () => reject(new ApiError("The upload timed out.", 0, "timeout", null));
    xhr.timeout = 30000;
    signal?.addEventListener("abort", () => xhr.abort());
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}

export async function listScans(limit = 20): Promise<ScanList> {
  const response = await fetch(`/api/scans?limit=${limit}`, {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw await toApiError(response);
  return (await response.json()) as ScanList;
}

export async function getScan(scanId: string): Promise<ScanDetail> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw await toApiError(response);
  return (await response.json()) as ScanDetail;
}
