import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  AuthenticationError,
  ConflictError,
  LightpixClient,
  NotFoundError,
  PayloadTooLargeError,
  PlanLimitError,
  QuotaExceededError,
  RateLimitError,
  ServerError,
  UnsupportedMediaTypeError,
  ValidationError,
  VERSION,
  WebhookSignatureError,
  errorFromResponse,
  verifyWebhookSignature,
} from '../dist/index.js';

const vectors = JSON.parse(readFileSync(new URL('./fixtures/webhook-vectors.json', import.meta.url), 'utf8'));
const errors = JSON.parse(readFileSync(new URL('./fixtures/errors.json', import.meta.url), 'utf8'));
const responses = JSON.parse(readFileSync(new URL('./fixtures/responses.json', import.meta.url), 'utf8'));

test('verifies webhook signature vectors', () => {
  for (const c of vectors.cases) {
    const headers = {
      'Lightpix-Webhook-Id': c.deliveryId,
      'Lightpix-Webhook-Timestamp': c.timestamp,
      'Lightpix-Signature': c.signature,
    };
    if (c.valid) {
      const payload = verifyWebhookSignature(c.rawBody, headers, c.secret, vectors.toleranceSeconds, c.now);
      assert.ok(payload && typeof payload === 'object');
    } else {
      assert.throws(
        () => verifyWebhookSignature(c.rawBody, headers, c.secret, vectors.toleranceSeconds, c.now),
        WebhookSignatureError,
        c.name,
      );
    }
  }
});

test('maps error fixtures to typed subclasses', () => {
  const map = {
    ValidationError,
    AuthenticationError,
    QuotaExceededError,
    PlanLimitError,
    NotFoundError,
    ConflictError,
    PayloadTooLargeError,
    UnsupportedMediaTypeError,
    RateLimitError,
    ServerError,
  };
  for (const e of errors) {
    const err = errorFromResponse(e.status, e.body, { 'x-request-id': e.body.requestId });
    assert.ok(err instanceof map[e.expectedClass], `status ${e.status}`);
    assert.equal(err.code, e.body.code);
    assert.equal(err.requestId, e.body.requestId);
  }
});

test('retries 503 with identical auto Idempotency-Key and redacts apiKey', async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, headers: init.headers });
    if (calls.length === 1) {
      return new Response(JSON.stringify({ ok: false, error: 'busy', code: 'service_unavailable' }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify(responses.convert), {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'x-ratelimit-limit': '5000',
        'x-ratelimit-remaining': '4123',
      },
    });
  };
  const client = new LightpixClient({ apiKey: 'lpk_secret_123', maxRetries: 2, fetchImpl: fakeFetch });
  assert.ok(!JSON.stringify(client).includes('lpk_secret_123'));

  const res = await client.convert(Buffer.from('fakeimg'), { format: 'webp', quality: 'auto' });
  assert.equal(calls.length, 2);
  assert.ok(calls[0].headers['Idempotency-Key']);
  assert.equal(calls[0].headers['Idempotency-Key'], calls[1].headers['Idempotency-Key']);
  assert.equal(calls[0].headers['User-Agent'], `Lightpix-Node/${VERSION}`);
  assert.equal(res._meta.rateLimitRemaining, 4123);
});

test('does not retry 401', async () => {
  let count = 0;
  const fakeFetch = async () => {
    count++;
    return new Response(JSON.stringify({ ok: false, error: 'bad key', code: 'unauthorized' }), { status: 401 });
  };
  const client = new LightpixClient({ apiKey: 'lpk_bad', maxRetries: 2, fetchImpl: fakeFetch });
  await assert.rejects(() => client.limits(), AuthenticationError);
  assert.equal(count, 1);
});
