export interface ApiErrorBody {
  detail?: unknown;
  error_code?: string;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly errorCode: string | null;
  readonly detail: string;
  readonly retryAfter: string | null;

  constructor(
    status: number,
    detail: string,
    errorCode: string | null = null,
    retryAfter: string | null = null
  ) {
    super(detail);
    this.name = "ApiClientError";
    this.status = status;
    this.detail = detail;
    this.errorCode = errorCode;
    this.retryAfter = retryAfter;
  }
}

export type QueryParamValue = string | number | boolean | null | undefined;
export type QueryParams = object;

export function buildQueryString(params?: QueryParams): string {
  if (!params) {
    return "";
  }
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params as Record<string, QueryParamValue>)) {
    if (value === undefined || value === null) {
      continue;
    }
    const str = String(value).trim();
    if (!str) {
      continue;
    }
    search.set(key, str);
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

function extractErrorDetail(body: unknown, status: number): {
  detail: string;
  errorCode: string | null;
} {
  if (typeof body === "object" && body !== null) {
    const record = body as ApiErrorBody;
    const errorCode = typeof record.error_code === "string" ? record.error_code : null;
    if (typeof record.detail === "string" && record.detail.trim()) {
      return { detail: record.detail.trim(), errorCode };
    }
    if (Array.isArray(record.detail) && record.detail.length > 0) {
      return { detail: "Request validation failed.", errorCode };
    }
  }
  return {
    detail: `Request failed with HTTP status ${status}.`,
    errorCode: null,
  };
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  params?: QueryParams;
  body?: unknown;
  signal?: AbortSignal;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", params, body, signal } = options;
  const url = `${path}${buildQueryString(params)}`;

  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  const init: RequestInit = {
    method,
    headers,
    signal,
  };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(url, init);
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new ApiClientError(
      0,
      "Unable to reach the HoneyTrace API. Ensure the backend service is running on 127.0.0.1:8003.",
      "NETWORK_ERROR"
    );
  }

  let parsedBody: unknown = null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      parsedBody = await response.json();
    } catch {
      parsedBody = null;
    }
  }

  if (!response.ok) {
    const { detail, errorCode } = extractErrorDetail(parsedBody, response.status);
    const retryAfter = response.headers.get("retry-after");
    throw new ApiClientError(response.status, detail, errorCode, retryAfter);
  }

  return parsedBody as T;
}
