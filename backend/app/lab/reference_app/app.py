"""Minimal reference application for the Postgres lab workload.

Standard-library HTTP server only; database access uses psycopg, the
project's pinned Postgres driver. This is a disposable lab fixture, not a
production service:

- one demo user and one demo token, both documented as
  demo-only; they must never guard real data or face a real network.
  The lab adapter supplies fresh random values per run through the
  environment; the static defaults apply only to a standalone hand-run.
- the service reads through a read-only database role; it cannot write.
- all connection details come from the environment set by the lab adapter.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import psycopg

PG = {
    "host": os.environ.get("PGHOST", "127.0.0.1"),
    "port": int(os.environ.get("PGPORT", "5432")),
    "dbname": os.environ.get("PGDATABASE", "payments"),
    "user": os.environ.get("PGUSER", "csx_reader"),
    "password": os.environ.get("PGPASSWORD", ""),
}
DEMO_USER = os.environ.get("DEMO_USER", "demo")
DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "demo-only")
DEMO_TOKEN = os.environ.get("DEMO_TOKEN", "demo-token-csx-lab")
APP_PORT = int(os.environ.get("APP_PORT", "8000"))


def _db():
    return psycopg.connect(connect_timeout=5, **PG)


def _orders():
    with _db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, customer, amount_cents FROM orders ORDER BY id")
            rows = cur.fetchall()
    orders = [{"id": r[0], "customer": r[1], "amount_cents": r[2]} for r in rows]
    return orders


def _create_order(customer, amount_cents):
    """One business transaction: an order and its settled payment, written
    as the read-mostly app role (INSERT only, never DELETE or UPDATE)."""
    with _db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO orders(customer, amount_cents) VALUES(%s, %s) RETURNING id",
                (customer, amount_cents))
            order_id = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO payments(order_id, amount_cents) VALUES(%s, %s)",
                (order_id, amount_cents))
        conn.commit()
    return {"id": order_id, "customer": customer, "amount_cents": amount_cents}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            try:
                orders = _orders()
                self._send(200, {"status": "ok", "database": "ok", "orders": len(orders)})
            except Exception:
                self._send(200, {"status": "degraded", "database": "error", "orders": None})
            return
        if path == "/orders":
            if self.headers.get("Authorization") != "Bearer " + DEMO_TOKEN:
                self._send(401, {"error": "unauthorized"})
                return
            try:
                orders = _orders()
                self._send(200, {"orders": orders,
                                 "total_cents": sum(o["amount_cents"] for o in orders)})
            except Exception as exc:
                self._send(503, {"error": type(exc).__name__})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            try:
                body = self._read_json()
            except Exception:
                self._send(400, {"error": "invalid_json"})
                return
            if body.get("username") == DEMO_USER and body.get("password") == DEMO_PASSWORD:
                self._send(200, {"token": DEMO_TOKEN})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        if path == "/orders":
            if self.headers.get("Authorization") != "Bearer " + DEMO_TOKEN:
                self._send(401, {"error": "unauthorized"})
                return
            try:
                body = self._read_json()
                customer = body["customer"]
                amount_cents = body["amount_cents"]
                if not isinstance(customer, str) or not customer or not isinstance(amount_cents, int) or amount_cents <= 0:
                    raise ValueError("invalid order")
            except Exception:
                self._send(400, {"error": "invalid_order"})
                return
            try:
                self._send(201, _create_order(customer, amount_cents))
            except Exception as exc:
                self._send(503, {"error": type(exc).__name__})
            return
        self._send(404, {"error": "not_found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    # Bind loopback by default. The Docker backend passes BIND_HOST=0.0.0.0:
    # Docker port publishing forwards to the container's network address,
    # so a loopback-only server is unreachable from the host even though
    # the container is running.
    BIND_HOST = os.environ.get("BIND_HOST", "127.0.0.1")
    ThreadingHTTPServer((BIND_HOST, APP_PORT), Handler).serve_forever()
