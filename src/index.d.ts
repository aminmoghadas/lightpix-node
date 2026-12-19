export declare const VERSION: string;
export declare const DEFAULT_BASE_URL: string;

export type OutputFormat = 'webp' | 'avif' | 'jpeg' | 'png';
export type CompressionMode = 'lossless' | 'glossy' | 'lossy';
export type FitMode = 'inside' | 'cover';

export interface ResponseMeta {
  rateLimitLimit: number | null;
  rateLimitRemaining: number | null;
  quotaWarningPercent: number | null;
  requestId: string | null;
  format: string | null;
  bytesIn: number | null;
  bytesOut: number | null;
  savedPercent: number | null;
}

export interface ConvertOptions {
  format?: OutputFormat;
  mode?: CompressionMode;
  quality?: number | 'auto';
  width?: number;
  height?: number;
  fit?: FitMode;
  position?: string;
  focus?: string;
  strip?: boolean;
  keepExif?: boolean;
  retentionMinutes?: number;
  variants?: Array<Record<string, unknown>> | string;
  idempotencyKey?: string;
  signal?: AbortSignal;
}

export interface BatchOptions extends ConvertOptions {
  optimize?: boolean;
  callbackUrl?: string;
  schedule?: 'now' | 'offpeak';
}

export type FileInput = string | Buffer | Uint8Array | Blob | { data: Buffer | Uint8Array | Blob; filename?: string; mime?: string };

export interface LightpixClientOptions {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
  userAgent?: string;
  fetchImpl?: typeof fetch;
}

export declare class LightpixError extends Error {
  status: number;
  code: string;
  data: Record<string, unknown> | null;
  requestId: string | null;
  headers: Record<string, string>;
  toJSON(): Record<string, unknown>;
}
export declare class AuthenticationError extends LightpixError {}
export declare class QuotaExceededError extends LightpixError {}
export declare class PlanLimitError extends LightpixError {}
export declare class NotFoundError extends LightpixError {}
export declare class ConflictError extends LightpixError {}
export declare class PayloadTooLargeError extends LightpixError {}
export declare class UnsupportedMediaTypeError extends LightpixError {}
export declare class ValidationError extends LightpixError {}
export declare class RateLimitError extends LightpixError {}
export declare class ServerError extends LightpixError {}
export declare class TimeoutError extends LightpixError {}
export declare class NetworkError extends LightpixError {}
export declare class WebhookSignatureError extends LightpixError {}

export declare function signWebhookPayload(
  secret: string,
  deliveryId: string,
  timestamp: string,
  rawBody: string | Buffer | Uint8Array,
): string;

export declare function verifyWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  headers: Headers | Record<string, string | string[] | undefined>,
  secret: string,
  toleranceSeconds?: number,
  nowSeconds?: number,
): Record<string, unknown>;

export declare function errorFromResponse(
  status: number,
  payload: Record<string, unknown> | null,
  headers?: Record<string, string>,
  fallback?: string,
): LightpixError;

export declare class LightpixClient {
  readonly batch: {
    submit(files: FileInput[], options?: BatchOptions): Promise<Record<string, unknown>>;
    list(opts?: { page?: number; limit?: number }): Promise<Record<string, unknown>>;
    get(batchId: string): Promise<Record<string, unknown>>;
    wait(batchId: string, opts?: { intervalMs?: number; timeoutMs?: number; signal?: AbortSignal }): Promise<Record<string, unknown>>;
  };
  readonly usage: {
    estimate(input: { units: number; feature?: 'optimize' | 'convert' }): Promise<Record<string, unknown>>;
    summary(): Promise<Record<string, unknown>>;
    daily(opts?: { days?: number }): Promise<Record<string, unknown>>;
  };
  constructor(options?: LightpixClientOptions);
  convert(files: FileInput | FileInput[], options?: ConvertOptions): Promise<Record<string, unknown>>;
  convertToFile(file: FileInput, outputPath: string, options?: ConvertOptions): Promise<ResponseMeta>;
  optimize(files: FileInput | FileInput[], options?: ConvertOptions): Promise<Record<string, unknown>>;
  optimizeToFile(file: FileInput, outputPath: string, options?: ConvertOptions): Promise<ResponseMeta>;
  downloadToFile(tokenOrUrl: string, outputPath: string): Promise<ResponseMeta>;
  limits(): Promise<Record<string, unknown>>;
  formats(): Promise<Record<string, unknown>>;
  conversionPairs(): Promise<Record<string, unknown>>;
  health(): Promise<Record<string, unknown>>;
}
