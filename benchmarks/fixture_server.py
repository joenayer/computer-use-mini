#!/usr/bin/env python3
"""Deterministic local HTTP fixture server for the reproducible MCP benchmark suite."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


def fresh_state():
    return {
        "signup_submitted": False,
        "signup_data": None,
        "signup_code": "CONF-8472",
        "orders": [
            {"id": "ORD-101", "customer": "Marcus Chen", "status": "Pending", "amount": 1240},
            {"id": "ORD-102", "customer": "Priya Nair", "status": "Shipped", "amount": 980},
            {"id": "ORD-103", "customer": "Devon Brooks", "status": "Pending", "amount": 3100},
            {"id": "ORD-104", "customer": "Hannah Kim", "status": "Pending", "amount": 2750},
            {"id": "ORD-105", "customer": "Liam Patel", "status": "Cancelled", "amount": 450},
            {"id": "ORD-106", "customer": "Sofia Gomez", "status": "Pending", "amount": 2200},
            {"id": "ORD-107", "customer": "Elena Vance", "status": "Pending", "amount": 1890},
            {"id": "ORD-108", "customer": "Noah Brooks", "status": "Pending", "amount": 640},
            {"id": "ORD-109", "customer": "Maya Lin", "status": "Approved", "amount": 1500},
        ],
        "escalated": False,
        "escalation_note": None,
        "escalation_token": "ESC-9914",
        "sync_called": False,
        "sync_error_code": "ERR_QUOTA_BURST_42",
        "sync_trace_id": "trc_7f3a91c0",
        "quote_calculated": False,
        "quote_total": None,
        "export_token": "EXP-5521-K9",
    }


STATE = fresh_state()

SIGNUP_HTML = """<!doctype html><html><head><title>SaaS Signup</title></head><body>
<h1>Workspace Signup</h1>
<form id="signup-form">
  <label>Full Name <input id="name" name="name" type="text" /></label><br/>
  <label>Work Email <input id="email" name="email" type="email" /></label><br/>
  <label>Role <select id="role" name="role">
    <option value="">Select role...</option>
    <option value="eng">Engineering Lead</option>
    <option value="ops">Operations</option>
    <option value="fin">Finance</option>
  </select></label><br/>
  <fieldset><legend>Plan</legend>
    <label><input type="radio" name="plan" value="starter" /> Starter</label>
    <label><input type="radio" name="plan" value="pro" /> Pro</label>
  </fieldset>
  <label>Password <input id="password" name="password" type="password" /></label><br/>
  <label><input id="terms" type="checkbox" /> I accept the Terms</label><br/>
  <button id="submit-btn" type="submit">Create Account</button>
</form>
<div id="msg" role="status"></div>
<script>
document.getElementById('signup-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const name = document.getElementById('name').value.trim();
  const email = document.getElementById('email').value.trim();
  const role = document.getElementById('role').value;
  const planEl = document.querySelector('input[name="plan"]:checked');
  const pw = document.getElementById('password').value;
  const terms = document.getElementById('terms').checked;
  const msg = document.getElementById('msg');
  if (!name || !email || !role || !planEl || !terms) {
    msg.textContent = 'Error: all fields and terms are required.';
    return;
  }
  if (pw.length < 10 || !/[0-9]/.test(pw) || !/[A-Z]/.test(pw)) {
    msg.textContent = 'Error: password must be at least 10 chars with an uppercase letter and digit.';
    return;
  }
  const r = await fetch('/api/signup', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name, email, role, plan: planEl.value})
  });
  const d = await r.json();
  msg.textContent = 'Account created! Confirmation code: ' + d.code;
});
</script></body></html>"""

ORDERS_HTML = """<!doctype html><html><head><title>Orders Admin</title></head><body>
<h1>Orders</h1>
<div>
  <label>Status Filter <select id="status-filter">
    <option value="All">All</option>
    <option value="Pending">Pending</option>
    <option value="Approved">Approved</option>
    <option value="Shipped">Shipped</option>
    <option value="Cancelled">Cancelled</option>
  </select></label>
  <button id="sort-amount">Sort Amount Desc</button>
</div>
<table border="1"><thead><tr><th>ID</th><th>Customer</th><th>Status</th><th>Amount</th><th>Action</th></tr></thead>
<tbody id="tbody"></tbody></table>
<div>
  <button id="prev-page">Prev</button>
  <span id="page-info">Page 1</span>
  <button id="next-page">Next</button>
</div>
<div id="detail" style="display:none;margin-top:16px;padding:12px;border:1px solid #333;">
  <h2 id="detail-title"></h2>
  <label>New Status <select id="edit-status">
    <option value="Pending">Pending</option>
    <option value="Approved">Approved</option>
    <option value="Shipped">Shipped</option>
  </select></label>
  <button id="save-order">Save Order</button>
  <div id="save-msg"></div>
</div>
<script>
let orders = [];
let page = 1;
const pageSize = 3;
let sortDesc = false;
let selectedId = null;

async function load() {
  const r = await fetch('/api/orders');
  orders = await r.json();
  render();
}
function render() {
  const st = document.getElementById('status-filter').value;
  let rows = orders.filter(o => st === 'All' || o.status === st);
  if (sortDesc) rows = [...rows].sort((a,b) => b.amount - a.amount);
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  if (page > totalPages) page = totalPages;
  const slice = rows.slice((page-1)*pageSize, page*pageSize);
  document.getElementById('page-info').textContent = `Page ${page} of ${totalPages}`;
  const tb = document.getElementById('tbody');
  tb.innerHTML = '';
  for (const o of slice) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${o.id}</td><td>${o.customer}</td><td>${o.status}</td><td>$${o.amount}</td><td><button data-id="${o.id}" class="open-btn">Open</button></td>`;
    tb.appendChild(tr);
  }
  document.querySelectorAll('.open-btn').forEach(b => b.addEventListener('click', () => {
    selectedId = b.dataset.id;
    const o = orders.find(x => x.id === selectedId);
    document.getElementById('detail').style.display = 'block';
    document.getElementById('detail-title').textContent = `Order ${o.id} - ${o.customer} ($${o.amount})`;
    document.getElementById('edit-status').value = o.status;
    document.getElementById('save-msg').textContent = '';
  }));
}
document.getElementById('status-filter').addEventListener('change', () => { page = 1; render(); });
document.getElementById('sort-amount').addEventListener('click', () => { sortDesc = true; page = 1; render(); });
document.getElementById('prev-page').addEventListener('click', () => { if (page > 1) { page--; render(); } });
document.getElementById('next-page').addEventListener('click', () => { page++; render(); });
document.getElementById('save-order').addEventListener('click', async () => {
  const status = document.getElementById('edit-status').value;
  const r = await fetch('/api/orders/update', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({id: selectedId, status})
  });
  const d = await r.json();
  document.getElementById('save-msg').textContent = `Saved ${d.id} as ${d.status} (amount $${d.amount})`;
  await load();
});
load();
</script></body></html>"""

PORTAL_HTML = """<!doctype html><html><head><title>Support Portal</title></head><body>
<h1>Support Escalation Portal</h1>
<ticket-widget></ticket-widget>
<script>
class TicketWidget extends HTMLElement {
  constructor() {
    super();
    const shadow = this.attachShadow({mode: 'open'});
    shadow.innerHTML = `
      <div>
        <p>Ticket #T-404: Payment Gateway Timeout</p>
        <button id="open-modal">Open Escalation Form</button>
        <div id="modal" style="display:none;margin-top:12px;border:1px solid #444;padding:12px;">
          <label>Escalation Note <input id="note" type="text" placeholder="Enter reason" /></label>
          <button id="escalate-btn">Escalate Now</button>
        </div>
        <div id="result" role="status"></div>
      </div>
    `;
    shadow.getElementById('open-modal').addEventListener('click', () => {
      shadow.getElementById('modal').style.display = 'block';
    });
    shadow.getElementById('escalate-btn').addEventListener('click', async () => {
      const note = shadow.getElementById('note').value.trim();
      if (!note) { shadow.getElementById('result').textContent = 'Note required'; return; }
      if (!window.confirm('Confirm escalation for Ticket #T-404?')) {
        shadow.getElementById('result').textContent = 'Cancelled';
        return;
      }
      const r = await fetch('/api/escalate', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({note})
      });
      const d = await r.json();
      shadow.getElementById('result').textContent = 'Escalated! Token: ' + d.token;
    });
  }
}
customElements.define('ticket-widget', TicketWidget);
</script></body></html>"""

DASHBOARD_HTML = """<!doctype html><html><head><title>Sync Dashboard</title></head><body>
<h1>Integration Dashboard</h1>
<button id="run-sync">Run Sync</button>
<div id="sync-status">Idle</div>
<script>
document.getElementById('run-sync').addEventListener('click', async () => {
  document.getElementById('sync-status').textContent = 'Syncing...';
  const r = await fetch('/api/v2/sync', {method: 'POST'});
  const data = await r.json();
  if (!r.ok) {
    console.error('SYNC_FAILED', data.error_code, 'trace=' + data.trace_id);
    document.getElementById('sync-status').textContent = 'Sync failed. Check developer console/network logs for details.';
  } else {
    document.getElementById('sync-status').textContent = 'OK';
  }
});
</script></body></html>"""

CATALOG_HTML = """<!doctype html><html><head><title>Catalog & Quote</title></head><body>
<h1>Product Quote Calculator</h1>
<p>Need Enterprise rates? <a id="ent-link" href="/pricing-ent" target="_blank">View Enterprise Pricing (new tab)</a></p>
<label>Seats <input id="seats" type="number" value="1" /></label><br/>
<label>Discount Code <input id="code" type="text" /></label><br/>
<button id="calc-btn">Calculate Quote</button>
<div id="quote-out"></div>
<script>
document.getElementById('calc-btn').addEventListener('click', async () => {
  const seats = parseInt(document.getElementById('seats').value, 10) || 0;
  const code = document.getElementById('code').value.trim();
  const r = await fetch('/api/quote', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({seats, code})
  });
  const d = await r.json();
  document.getElementById('quote-out').textContent = d.error ? ('Error: ' + d.error) : ('Final Monthly Total: $' + d.total);
});
</script></body></html>"""

PRICING_ENT_HTML = """<!doctype html><html><head><title>Enterprise Pricing</title></head><body>
<h1>Enterprise Tier Rates</h1>
<p>Standard Enterprise seat price: <strong>$45</strong> per seat / month.</p>
<p>Active Q4 Partner Discount Code: <code id="promo">PARTNER20</code> (20% off total).</p>
</body></html>"""

EXPORT_HTML = """<!doctype html><html><head><title>Export Verification</title></head><body>
<h1>System Export Verification</h1>
<p>Current verification token: <strong id="exp-tok">EXP-5521-K9</strong></p>
<p>Dataset version: <span id="ds-ver">2026.12</span></p>
</body></html>"""


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path
        routes = {
            "/signup": SIGNUP_HTML,
            "/orders": ORDERS_HTML,
            "/portal": PORTAL_HTML,
            "/dashboard": DASHBOARD_HTML,
            "/catalog": CATALOG_HTML,
            "/pricing-ent": PRICING_ENT_HTML,
            "/export": EXPORT_HTML,
        }
        if path in routes:
            self._send(200, routes[path])
        elif path == "/api/orders":
            self._send(200, json.dumps(STATE["orders"]), "application/json")
        elif path == "/state":
            self._send(200, json.dumps(STATE), "application/json")
        else:
            self._send(404, "not found")

    def do_POST(self):
        global STATE
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}") if n > 0 else {}
        if path == "/reset":
            STATE = fresh_state()
            self._send(200, json.dumps({"ok": True}), "application/json")
        elif path == "/api/signup":
            STATE["signup_submitted"] = True
            STATE["signup_data"] = body
            self._send(200, json.dumps({"code": STATE["signup_code"]}), "application/json")
        elif path == "/api/orders/update":
            for order in STATE["orders"]:
                if order["id"] == body.get("id"):
                    order["status"] = body.get("status", order["status"])
                    self._send(200, json.dumps(order), "application/json")
                    return
            self._send(404, json.dumps({"error": "not found"}), "application/json")
        elif path == "/api/escalate":
            STATE["escalated"] = True
            STATE["escalation_note"] = body.get("note")
            self._send(200, json.dumps({"token": STATE["escalation_token"]}), "application/json")
        elif path == "/api/v2/sync":
            STATE["sync_called"] = True
            self._send(
                500,
                json.dumps(
                    {
                        "ok": False,
                        "error_code": STATE["sync_error_code"],
                        "trace_id": STATE["sync_trace_id"],
                        "message": "Upstream quota exceeded",
                    }
                ),
                "application/json",
            )
        elif path == "/api/quote":
            seats = int(body.get("seats", 0))
            code = str(body.get("code", "")).upper()
            if code != "PARTNER20":
                self._send(400, json.dumps({"error": "Invalid discount code"}), "application/json")
                return
            total = int(round(seats * 45 * 0.80))
            STATE["quote_calculated"] = True
            STATE["quote_total"] = total
            self._send(200, json.dumps({"seats": seats, "total": total}), "application/json")
        else:
            self._send(404, json.dumps({"error": "unknown"}), "application/json")


def main():
    parser = argparse.ArgumentParser(description="Deterministic MCP benchmark fixture server")
    parser.add_argument("port", nargs="?", type=int, default=18920, help="Listen port (default: 18920)")
    args = parser.parse_args()
    srv = ReusableThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Fixture server listening on http://127.0.0.1:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
