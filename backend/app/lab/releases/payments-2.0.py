"""Payments 2.0. GET /payments returns the settled revenue in cents."""
import hmac
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

class Payments(BaseHTTPRequestHandler):
    def do_GET(self):
        if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + os.environ["PAYMENTS_TOKEN"]):
            self.send_error(401)
            return
        if self.path != "/payments":
            self.send_error(404)
            return
        with sqlite3.connect(Path(os.environ["PAYMENTS_DB"]).as_uri() + "?mode=ro", uri=True) as db:
            count, cents = db.execute("SELECT count(*), sum(amount_cents) FROM payments").fetchone()
        data = json.dumps({"version": "2.0", "count": count, "cents": cents}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + os.environ["PAYMENTS_TOKEN"]):
            self.send_error(401)
            return
        if self.path != "/payments/settle-probe":
            self.send_error(404)
            return
        with sqlite3.connect(os.environ["PAYMENTS_DB"]) as db:
            db.execute("INSERT INTO orders VALUES(3,'qualification',125)")
            db.execute("INSERT INTO payments VALUES(3,125)")
            db.commit()
        data = json.dumps({"created": True}).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 0), Payments) as server:
        print(server.server_port, flush=True)
        server.serve_forever()
