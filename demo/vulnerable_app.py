"""INTENTIONALLY VULNERABLE demo web app for Guard — localhost only.

This exists so the CyberShield demo can show detection and blocking without
attacking anyone else's system. Never expose it outside this machine.
"""
import time

from flask import Flask, request

app = Flask(__name__)


@app.get("/")
def index():
    return """<!doctype html><html><head><title>Demo shop</title></head><body>
    <h1>Demo shop (intentionally vulnerable)</h1>
    <ul>
      <li><a href="/search?q=shoes">/search?q=shoes</a> — reflected input</li>
      <li><a href="/login?user=admin">/login?user=admin</a> — weak login check</li>
      <li><a href="/calc?expr=1%2B1">/calc?expr=1+1</a> — unsafe eval</li>
      <li><a href="/slow">/slow</a> — slow backend response</li>
      <li><a href="/.env">/.env</a> — exposed configuration</li>
      <li><a href="/admin">/admin</a> — no login check</li>
    </ul></body></html>"""


@app.get("/search")
def search():
    query = request.args.get("q", "")
    return f"<h1>Results for</h1><p>You searched for: {query}</p>"


@app.get("/login")
def login():
    user = request.args.get("user", "")
    # Deliberately builds a query string instead of using parameters.
    query = f"SELECT * FROM users WHERE name = '{user}'"
    return f"<p>Debug query: {query}</p>"


@app.get("/calc")
def calc():
    expression = request.args.get("expr", "1+1")
    try:
        result = eval(expression)  # noqa: S307 - intentional demo weakness
    except Exception:
        result = "error"
    return f"<p>Result: {result}</p>"


@app.get("/slow")
def slow():
    time.sleep(2)
    return "<p>Slow response finished.</p>"


@app.get("/.env")
def env_file():
    return "APP_SECRET=demo-only-not-real\nDATABASE_URL=sqlite:///demo.db\n"


@app.get("/admin")
def admin():
    return "<h1>Admin panel</h1><p>No authentication — deliberately insecure.</p>"


if __name__ == "__main__":
    # Strict local binding and debug off: this is a lab target, not a service.
    app.run(host="127.0.0.1", port=5001, debug=False)
