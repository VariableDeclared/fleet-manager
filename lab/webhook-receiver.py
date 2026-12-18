#!/usr/bin/env python3
"""Minimal fleet-manager webhook receiver for the lab: prints each event and checks its signature.

    FLEET_WEBHOOK_SECRET=lab-webhook-secret-000001 lab/webhook-receiver.py [port]

Also a reference for verifying deliveries: the signature is
    X-Fleet-Signature: sha256=<hex HMAC-SHA256(secret, "<X-Fleet-Timestamp>.<raw body>")>
Reject stale timestamps to stop replays, and de-duplicate on X-Fleet-Delivery.
"""
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = os.environ.get("FLEET_WEBHOOK_SECRET", "").encode()
MAX_SKEW = 300
seen = set()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ts = self.headers.get("X-Fleet-Timestamp", "")
        sig = self.headers.get("X-Fleet-Signature", "")
        delivery = self.headers.get("X-Fleet-Delivery", "")
        if SECRET:
            want = "sha256=" + hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, sig) or abs(time.time() - int(ts or 0)) > MAX_SKEW:
                print("REJECTED: bad or stale signature", flush=True)
                self.send_response(401)
                self.end_headers()
                return
        if delivery in seen:
            print(f"duplicate delivery {delivery}, ignored", flush=True)
        else:
            seen.add(delivery)
            event = json.loads(body)
            alert = event.get("alert") or {}
            host = (alert.get("host") or {}).get("hostname", "-")
            verified = "signature ok" if SECRET else "unsigned"
            line = f"[{time.strftime('%H:%M:%S')}] {event['kind'].upper():8} {verified}"
            if alert:
                line += f"  {alert['severity']:8} {alert['rule']:<14} {host:<16} {alert['summary']}"
                if event.get("repeat"):
                    line += "  (repeat)"
            else:
                line += f"  {event.get('message', '')}"
            print(line, flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


port = int(sys.argv[1]) if len(sys.argv) > 1 else 18090
print(f"listening on 127.0.0.1:{port}", flush=True)
HTTPServer(("127.0.0.1", port), Handler).serve_forever()
