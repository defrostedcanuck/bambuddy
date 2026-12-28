# Signed webhook notifications

A **Webhook** notification provider can sign what it sends, so the receiver can
check that a delivery came from Bambuddy, was not changed on the way, and is
not an old delivery sent again (#4144).

## Turning it on

Edit the webhook provider in **Settings > Notifications** and press
**Create secret** under **Signing secret**. Copy the secret (it starts with
`whsec_`) into the receiving application: Bambuddy shows it only this once.
**New secret** replaces it at once; **Stop signing** removes it. Without a
secret, deliveries are sent exactly as before.

The API does the same: `POST /api/v1/notifications/{id}/signing-secret`
returns `{"signing_secret": "whsec_..."}`, `DELETE` on the same path stops the
signing, and a provider's `has_signing_secret` says whether it signs.

## What a signed delivery carries

| Header | Value |
|---|---|
| `X-Bambuddy-Event-Id` | One id per event (a UUID). The same on every attempt to deliver that event. |
| `X-Bambuddy-Timestamp` | Unix time in seconds when this attempt was sent. |
| `X-Bambuddy-Signature` | `v1=` and the lowercase hex HMAC-SHA256 of `{timestamp}.{raw body}`, keyed with the secret. |

A signed delivery that cannot reach the receiver, or gets `429` or a `5xx`
back, is sent again after 1 and 3 seconds (three attempts in all), with the
same event id and body and a new timestamp and signature. Store the event ids
you have handled and ignore one you have already seen.

## Verifying it

1. Read the raw request body as bytes, before any JSON parsing.
2. Compute HMAC-SHA256 over `timestamp + "." + body` with the secret and
   compare `v1=<hex>` to `X-Bambuddy-Signature` in constant time.
3. Refuse a timestamp more than five minutes from your clock.
4. Ignore an `X-Bambuddy-Event-Id` you have already handled.

Python:

```python
import hashlib
import hmac
import time


def verify(secret: str, body: bytes, timestamp: str, signature: str, tolerance: int = 300) -> bool:
    if abs(time.time() - int(timestamp)) > tolerance:
        return False
    expected = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"v1={expected}", signature)
```

Node.js:

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

export function verify(secret, rawBody, timestamp, signature, tolerance = 300) {
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > tolerance) return false;
  const expected = 'v1=' + createHmac('sha256', secret).update(`${timestamp}.`).update(rawBody).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && timingSafeEqual(a, b);
}
```

The secret is stored encrypted (the same key as two-factor and SSO secrets,
`MFA_ENCRYPTION_KEY` or `DATA_DIR/.mfa_encryption_key`) and never written to
the log.
