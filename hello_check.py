"""Phase 2 Flask check. Safe to delete after Phase 2."""
from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    return "CyberShield environment OK"


if __name__ == "__main__":
    # 127.0.0.1 means "this computer only"; debug is off on purpose.
    app.run(host="127.0.0.1", port=5000, debug=False)