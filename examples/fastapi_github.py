"""
Runnable example: a GitHub webhook endpoint (FastAPI) that verifies
X-Hub-Signature-256 against the raw body, deduplicates deliveries and
returns 2xx fast.

    pip install fastapi uvicorn
    GITHUB_WEBHOOK_SECRET=... uvicorn examples.fastapi_github:app --reload

Replay a signed request with:

    node bin/cronguard.js replay --provider github --secret "$GITHUB_WEBHOOK_SECRET" \
      --body-file payload.json --url http://localhost:8000/webhooks/github
"""

import hashlib
import hmac
import json
import os
import time

from fastapi import FastAPI, Header, HTTPException, Request

app = FastAPI()
SECRET = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
if not SECRET:
    raise RuntimeError("GITHUB_WEBHOOK_SECRET is required")

seen_deliveries: dict[str, float] = {}
DLQ: list[dict] = []


@app.post("/webhooks/github")
async def github_webhook(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None),
    x_github_delivery: str | None = Header(default=None),
    x_github_event: str | None = Header(default=None),
):
    # 1. Raw bytes — never await request.json() before verifying.
    raw = await request.body()

    if not x_hub_signature_256:
        raise HTTPException(400, "missing_signature_header")
    if not x_hub_signature_256.startswith("sha256="):
        raise HTTPException(400, "wrong_signature_prefix")

    expected = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()

    # 2. Constant-time comparison.
    if not hmac.compare_digest(expected, x_hub_signature_256):
        raise HTTPException(400, "signature_mismatch")

    # 3. GitHub signs only the body, so the timestamp is not authenticated:
    #    deduplicate on the delivery ID instead.
    if x_github_delivery and x_github_delivery in seen_deliveries:
        return {"received": True, "duplicate": True}
    if x_github_delivery:
        seen_deliveries[x_github_delivery] = time.time()

    payload = json.loads(raw)

    # 4. Process with a DLQ; never let an exception turn into a 500 retry storm.
    try:
        await handle(x_github_event, payload)
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all for the DLQ
        DLQ.append(
            {
                "delivery": x_github_delivery,
                "event": x_github_event,
                "error": str(exc),
                "failed_at": time.time(),
            }
        )

    return {"received": True}


async def handle(event: str | None, payload: dict) -> None:
    if event == "push":
        # await db.repos.record_push(payload["repository"]["full_name"], payload["after"])
        pass


@app.get("/admin/dlq")
async def dlq() -> dict:
    return {"depth": len(DLQ), "items": DLQ}
