import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { createWriteStream, readFileSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { basename, dirname } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

export const VERSION = '1.0.0';
export const DEFAULT_BASE_URL = 'https://api.lwp.ir/v1';

const RETRYABLE_STATUSES = new Set([429, 500, 502, 503, 504]);

export class LightpixError extends Error {
  status        ;
  code        ;
  data                                ;
  requestId               ;
  headers                        ;

  constructor(
    message        ,
    opts   
                      
                    
                                            
                                
                                       
                      
      = {},
  ) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = new.target.name;
    this.status = opts.status ?? 0;
    this.code = opts.code ?? 'error';
    this.data = opts.data ?? null;
    this.requestId = opts.requestId ?? null;
    this.headers = opts.headers ?? {};
  }

  toJSON()                          {
    return {
      name: this.name,
      message: this.message,
      status: this.status,
      code: this.code,
      data: this.data,
      requestId: this.requestId,
    };
  }
}

export class AuthenticationError extends LightpixError {}
export class QuotaExceededError extends LightpixError {}
export class PlanLimitError extends LightpixError {}
export class NotFoundError extends LightpixError {}
export class ConflictError extends LightpixError {}
export class PayloadTooLargeError extends LightpixError {}
export class UnsupportedMediaTypeError extends LightpixError {}
export class ValidationError extends LightpixError {}
export class RateLimitError extends LightpixError {}
export class ServerError extends LightpixError {}
export class TimeoutError extends LightpixError {}
export class NetworkError extends LightpixError {}
export class WebhookSignatureError extends LightpixError {}

export function errorFromResponse(
  status        ,
  payload                                ,
  headers                         = {},
  fallback = `HTTP ${status}`,
)                {
  const message = typeof payload?.error === 'string' ? payload.error : fallback;
  const code = typeof payload?.code === 'string' ? payload.code : 'error';
  const data =
    payload?.data && typeof payload.data === 'object' && !Array.isArray(payload.data)
      ? (payload.data                           )
      : null;
  const requestId =
    typeof payload?.requestId === 'string'
      ? payload.requestId
      : (headers['x-request-id'] ?? null);
  const opts = { status, code, data, requestId, headers };

  if (status === 401) return new AuthenticationError(message, opts);
  if (status === 402) return new QuotaExceededError(message, opts);
  if (status === 403) return new PlanLimitError(message, opts);
  if (status === 404) return new NotFoundError(message, opts);
  if (status === 409) return new ConflictError(message, opts);
  if (status === 413) return new PayloadTooLargeError(message, opts);
  if (status === 415) return new UnsupportedMediaTypeError(message, opts);
  if (status === 400 || status === 422) return new ValidationError(message, opts);
  if (status === 429) return new RateLimitError(message, opts);
  if (status >= 500) return new ServerError(message, opts);
  return new LightpixError(message, opts);
}

function headersToLowerRecord(headers         )                         {
  const out                         = {};
  if (!headers) return out;
  if (typeof (headers           ).forEach === 'function') {
    (headers           ).forEach((value, key) => {
      out[key.toLowerCase()] = value;
    });
    return out;
  }
  for (const [k, v] of Object.entries(headers                           )) {
    if (Array.isArray(v)) out[k.toLowerCase()] = String(v[0] ?? '');
    else if (v !== undefined) out[k.toLowerCase()] = String(v);
  }
  return out;
}

export function extractMeta(headers         )                          {
  const h = headersToLowerRecord(headers);
  const num = (k        )                => {
    const v = h[k];
    if (v === undefined || v === '') return null;
    const n = Number(v);
    return Number.isFinite(n) ? n : null;
  };
  return {
    rateLimitLimit: num('x-ratelimit-limit'),
    rateLimitRemaining: num('x-ratelimit-remaining'),
    quotaWarningPercent: num('x-lightpix-quota-warning'),
    requestId: h['x-request-id'] ?? null,
    format: h['x-lightpix-format'] ?? null,
    bytesIn: num('x-lightpix-bytes-in'),
    bytesOut: num('x-lightpix-bytes-out'),
    savedPercent: num('x-lightpix-saved-percent'),
  };
}

export function signWebhookPayload(
  secret        ,
  deliveryId        ,
  timestamp        ,
  rawBody                              ,
)         {
  const mac = createHmac('sha256', secret);
  mac.update(`${deliveryId}.${timestamp}.`);
  mac.update(rawBody);
  return `v1=${mac.digest('hex')}`;
}

export function verifyWebhookSignature(
  rawBody                              ,
  headers                                                         ,
  secret        ,
  toleranceSeconds = 300,
  nowSeconds         = Math.floor(Date.now() / 1000),
)                          {
  if (!secret) {
    throw new WebhookSignatureError('Webhook secret is required', {
      status: 401,
      code: 'webhook_signature_invalid',
    });
  }
  const h = headersToLowerRecord(headers);
  const id = (h['lightpix-webhook-id'] ?? '').trim();
  const timestamp = (h['lightpix-webhook-timestamp'] ?? '').trim();
  const signature = (h['lightpix-signature'] ?? '').trim();

  if (!id || !timestamp || !signature) {
    throw new WebhookSignatureError('Missing Lightpix webhook headers', {
      status: 401,
      code: 'webhook_headers_missing',
    });
  }
  if (!/^\d+$/.test(timestamp)) {
    throw new WebhookSignatureError('Invalid webhook timestamp', {
      status: 401,
      code: 'webhook_timestamp_invalid',
    });
  }
  const ts = Number(timestamp);
  if (toleranceSeconds > 0 && Math.abs(nowSeconds - ts) > toleranceSeconds) {
    throw new WebhookSignatureError('Webhook timestamp outside tolerance window', {
      status: 401,
      code: 'webhook_timestamp_expired',
    });
  }

  const expected = signWebhookPayload(secret, id, timestamp, rawBody);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signature, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new WebhookSignatureError('Invalid Lightpix webhook signature', {
      status: 401,
      code: 'webhook_signature_invalid',
    });
  }

  const text =
    typeof rawBody === 'string' ? rawBody : Buffer.from(rawBody).toString('utf8');
  try {
    return JSON.parse(text)                           ;
  } catch (err) {
    throw new WebhookSignatureError('Invalid webhook JSON payload', {
      status: 400,
      code: 'webhook_payload_invalid',
      cause: err,
    });
  }
}

function toBlobPart(input         )                                   {
  if (typeof input === 'string') {
    const buf = readFileSync(input);
    return { blob: new Blob([buf]), filename: basename(input) };
  }
  if (input instanceof Blob) {
    const name = typeof (input        ).name === 'string' && (input        ).name ? (input        ).name : 'image.bin';
    return { blob: input, filename: name };
  }
  if (input instanceof Uint8Array || Buffer.isBuffer(input)) {
    return { blob: new Blob([new Uint8Array(input)]), filename: 'image.bin' };
  }
  if (input && typeof input === 'object' && 'data' in input) {
    const obj = input                                                                          ;
    const blob =
      obj.data instanceof Blob
        ? obj.data
        : new Blob([new Uint8Array(obj.data)], obj.mime ? { type: obj.mime } : undefined);
    return { blob, filename: obj.filename ?? 'image.bin' };
  }
  throw new ValidationError('Unsupported file input type', { status: 400, code: 'invalid_input' });
}

function delayMs(attempt        , headers                         = {})         {
  const retryAfter = headers['retry-after'];
  if (retryAfter && /^\d+(\.\d+)?$/.test(retryAfter)) {
    return Math.max(100, Math.min(Number(retryAfter) * 1000, 30_000));
  }
  const exp = 500 * 2 ** attempt;
  const jitter = Math.floor(Math.random() * Math.max(50, exp * 0.25));
  return Math.min(exp + jitter, 15_000);
}

const sleep = (ms        )                => new Promise((r) => setTimeout(r, ms));

                                        
                  
                   
                     
                      
                     
                           
 

export class LightpixClient {
                   apiKey        ;
                   baseUrl        ;
                   origin        ;
                   timeoutMs        ;
                   maxRetries        ;
                   userAgent        ;
                   fetchImpl              ;

           batch   
                                                                                                      
                                                                                         
                                                               
                                                                                                                                          
   ;

           usage   
                                                                                                               
                                                    
                                                                          
   ;

  constructor(options                        = {}) {
    const resolved = options.apiKey ?? process.env.LIGHTPIX_API_KEY ?? '';
    if (!resolved) {
      throw new Error('Lightpix API key is required (pass apiKey or set LIGHTPIX_API_KEY).');
    }
    this.apiKey = resolved;
    this.baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
    this.origin = new URL(this.baseUrl).origin;
    this.timeoutMs = options.timeoutMs ?? 120_000;
    this.maxRetries = Math.max(0, options.maxRetries ?? 2);
    this.userAgent = options.userAgent ?? `Lightpix-Node/${VERSION}`;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;

    this.batch = {
      submit: (files, opts = {}) => {
        const form = this.buildForm(files, opts, { includeOptimize: true });
        if (opts.callbackUrl) form.append('callbackUrl', String(opts.callbackUrl));
        if (opts.schedule) form.append('schedule', String(opts.schedule));
        const key = typeof opts.idempotencyKey === 'string' && opts.idempotencyKey ? opts.idempotencyKey : randomUUID();
        return this.requestJson('POST', '/batch', {
          body: form,
          idempotencyKey: key,
          signal: opts.signal                           ,
        });
      },
      list: ({ page = 1, limit = 20 } = {}) =>
        this.requestJson('GET', `/batch?page=${encodeURIComponent(page)}&limit=${encodeURIComponent(limit)}`, { timeoutMs: 30_000 }),
      get: (batchId) =>
        this.requestJson('GET', `/batch/${encodeURIComponent(batchId)}`, { timeoutMs: 30_000 }),
      wait: async (batchId, { intervalMs = 2000, timeoutMs = 300_000, signal } = {}) => {
        const deadline = Date.now() + timeoutMs;
        while (true) {
          if (signal?.aborted) throw new TimeoutError('Batch wait aborted', { status: 499, code: 'aborted' });
          const view = await this.batch.get(batchId);
          if ((view.data                                       )?.status === 'completed') return view;
          if (Date.now() >= deadline) {
            throw new TimeoutError(`Batch ${batchId} did not finish within ${timeoutMs}ms`, { status: 504, code: 'timeout' });
          }
          await sleep(Math.max(100, intervalMs));
        }
      },
    };

    this.usage = {
      estimate: ({ units, feature = 'optimize' }) =>
        this.requestJson('POST', '/usage/estimate', {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ units, feature }),
          timeoutMs: 30_000,
        }),
      summary: () => this.requestJson('GET', '/usage/summary', { timeoutMs: 30_000 }),
      daily: ({ days = 14 } = {}) =>
        this.requestJson('GET', `/usage/daily?days=${encodeURIComponent(days)}`, { timeoutMs: 30_000 }),
    };
  }

  toJSON()                          {
    return {
      baseUrl: this.baseUrl,
      apiKey: '***redacted***',
      userAgent: this.userAgent,
      timeoutMs: this.timeoutMs,
    };
  }

  convert(files                     , options                          = {})                                   {
    const list = Array.isArray(files) ? files : [files];
    const form = this.buildForm(list, options, { includeFormat: true });
    const key = typeof options.idempotencyKey === 'string' && options.idempotencyKey ? options.idempotencyKey : randomUUID();
    return this.requestJson('POST', '/convert', {
      body: form,
      idempotencyKey: key,
      signal: options.signal                           ,
    });
  }

  async convertToFile(file         , outputPath        , options                          = {})                                   {
    const form = this.buildForm([file], { ...options, return: 'binary' }, { includeFormat: true });
    const key = typeof options.idempotencyKey === 'string' && options.idempotencyKey ? options.idempotencyKey : randomUUID();
    return this.streamToFile('POST', '/convert', outputPath, {
      body: form,
      idempotencyKey: key,
      signal: options.signal                           ,
    });
  }

  optimize(files                     , options                          = {})                                   {
    const list = Array.isArray(files) ? files : [files];
    const form = this.buildForm(list, options, { includeFormat: false });
    const key = typeof options.idempotencyKey === 'string' && options.idempotencyKey ? options.idempotencyKey : randomUUID();
    return this.requestJson('POST', '/optimize', {
      body: form,
      idempotencyKey: key,
      signal: options.signal                           ,
    });
  }

  async optimizeToFile(file         , outputPath        , options                          = {})                                   {
    const form = this.buildForm([file], { ...options, return: 'binary' }, { includeFormat: false });
    const key = typeof options.idempotencyKey === 'string' && options.idempotencyKey ? options.idempotencyKey : randomUUID();
    return this.streamToFile('POST', '/optimize', outputPath, {
      body: form,
      idempotencyKey: key,
      signal: options.signal                           ,
    });
  }

  async downloadToFile(tokenOrUrl        , outputPath        )                                   {
    const url = tokenOrUrl.startsWith('http://') || tokenOrUrl.startsWith('https://')
      ? tokenOrUrl
      : tokenOrUrl.startsWith('/v1/')
        ? `${this.origin}${tokenOrUrl}`
        : `${this.baseUrl}/download/${encodeURIComponent(tokenOrUrl)}`;
    return this.streamAbsoluteToFile('GET', url, outputPath, { authenticated: false, timeoutMs: 60_000 });
  }

  limits()                                   {
    return this.requestJson('GET', '/convert/limits', { timeoutMs: 30_000 });
  }

  formats()                                   {
    return this.requestJson('GET', '/public/formats', { authenticated: false, timeoutMs: 30_000 });
  }

  conversionPairs()                                   {
    return this.requestJson('GET', '/public/conversion-pairs', { authenticated: false, timeoutMs: 30_000 });
  }

  health()                                   {
    return this.requestJson('GET', '/health', { authenticated: false, timeoutMs: 15_000 });
  }

          buildForm(
    files           ,
    options                         ,
    flags                                                         = {},
  )           {
    const form = new FormData();
    for (const f of files) {
      const { blob, filename } = toBlobPart(f);
      form.append('image', blob, filename);
    }
    if (flags.includeOptimize && options.optimize !== undefined) {
      form.append('optimize', String(Boolean(options.optimize)));
    }
    const keys = ['mode', 'quality', 'width', 'height', 'fit', 'position', 'focus', 'strip', 'keepExif', 'return'];
    if (flags.includeFormat !== false) keys.push('format');
    for (const k of keys) {
      if (options[k] !== undefined && options[k] !== null) {
        form.append(k, String(options[k]));
      }
    }
    if (options.retentionMinutes !== undefined) {
      form.append('retention_minutes', String(options.retentionMinutes));
    }
    if (options.variants !== undefined) {
      form.append(
        'variants',
        typeof options.variants === 'string' ? options.variants : JSON.stringify(options.variants),
      );
    }
    return form;
  }

          async requestJson(
    method        ,
    path        ,
    opts   
                      
                                       
                              
                              
                         
                           
      = {},
  )                                   {
    const resp = await this.fetchWithRetry(method, `${this.baseUrl}${path}`, opts);
    const json = (await resp.json())                           ;
    return { ...json, _meta: extractMeta(resp.headers) };
  }

          async streamToFile(
    method        ,
    path        ,
    outputPath        ,
    opts   
                      
                              
                           
                         
      = {},
  )                                   {
    return this.streamAbsoluteToFile(method, `${this.baseUrl}${path}`, outputPath, opts);
  }

          async streamAbsoluteToFile(
    method        ,
    url        ,
    outputPath        ,
    opts   
                      
                              
                              
                           
                         
      = {},
  )                                   {
    const resp = await this.fetchWithRetry(method, url, { ...opts, accept: '*/*' });
    await mkdir(dirname(outputPath), { recursive: true });
    if (!resp.body) {
      throw new NetworkError('Empty response body from Lightpix API');
    }
    await pipeline(
      Readable.fromWeb(resp.body                                                       ),
      createWriteStream(outputPath),
    );
    return extractMeta(resp.headers);
  }

          async fetchWithRetry(
    method        ,
    url        ,
    opts   
                      
                                       
                              
                              
                      
                         
                           
      = {},
  )                    {
    const headers                         = {
      Accept: opts.accept ?? 'application/json',
      'User-Agent': this.userAgent,
      ...(opts.headers ?? {}),
    };
    if (opts.authenticated !== false) headers['x-api-key'] = this.apiKey;
    if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;

    const timeout = opts.timeoutMs ?? this.timeoutMs;
    for (let attempt = 0; ; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeout);
      const onExternalAbort = () => controller.abort();
      opts.signal?.addEventListener('abort', onExternalAbort, { once: true });

      try {
        const resp = await this.fetchImpl(url, {
          method,
          headers,
          body: opts.body,
          signal: controller.signal,
        });
        if (resp.ok) return resp;

        const respHeaders = headersToLowerRecord(resp.headers);
        if (RETRYABLE_STATUSES.has(resp.status) && attempt < this.maxRetries) {
          await sleep(delayMs(attempt, respHeaders));
          continue;
        }
        let payload                                 = null;
        try {
          payload = (await resp.json())                           ;
        } catch {
          payload = null;
        }
        throw errorFromResponse(resp.status, payload, respHeaders);
      } catch (err) {
        if (err instanceof LightpixError) throw err;
        const isAbort = (err         )?.name === 'AbortError';
        if (attempt < this.maxRetries && !opts.signal?.aborted) {
          await sleep(delayMs(attempt));
          continue;
        }
        if (isAbort) {
          throw new TimeoutError(`Request timed out after ${timeout}ms`, { status: 504, code: 'timeout', cause: err });
        }
        throw new NetworkError((err         )?.message ?? 'Network error', { code: 'network_error', cause: err });
      } finally {
        clearTimeout(timer);
        opts.signal?.removeEventListener('abort', onExternalAbort);
      }
    }
  }
}
