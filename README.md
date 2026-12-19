# @lightpix/sdk

Official Node.js / TypeScript SDK (`Node.js >= 20`, zero runtime dependencies) for the [Lightpix](https://lwp.ir/developers) image optimization & conversion API (`v1`).

## Installation

```bash
npm install @lightpix/sdk
```

## Quick Start

```ts
import { LightpixClient } from '@lightpix/sdk';

const client = new LightpixClient({ apiKey: process.env.LIGHTPIX_API_KEY });
const meta = await client.convertToFile('photo.jpg', 'photo.webp', {
  format: 'webp',
  quality: 'auto',
});
console.log(`${meta.savedPercent}% smaller`);
```

## Webhook Verification

```ts
import { verifyWebhookSignature } from '@lightpix/sdk';

const event = verifyWebhookSignature(rawBody, req.headers, process.env.LIGHTPIX_WEBHOOK_SECRET!);
```

## License

MIT
