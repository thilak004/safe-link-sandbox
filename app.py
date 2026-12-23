from flask import Flask, request, jsonify, render_template
from urllib.parse import urlparse
import ipaddress

app = Flask(__name__)
@app.route("/")
def home():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if len(url) > 2048:
        return jsonify({
            "status": "Invalid URL",
            "message": "URL is too long."
        }), 400

    parsed = urlparse(url)

    if parsed.scheme not in ["http", "https"] or not parsed.hostname:
        return jsonify({
            "status": "Invalid URL",
            "message": "Please enter a valid URL."
        }), 400

    host = parsed.hostname.lower()
    reasons = []

    if parsed.scheme == "http":
        reasons.append("Website does not use HTTPS")

    if "@" in url:
        reasons.append("URL contains an @ symbol")

    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("Domain uses encoded characters")

    try:
        ipaddress.ip_address(host)
        reasons.append("Website uses an IP address")
    except ValueError:
        pass

    suspicious_words = [
        "login", "verify", "free-gift",
        "password", "banking", "prize"
    ]

    if any(word in url.lower() for word in suspicious_words):
        reasons.append("URL contains suspicious keywords")

    if len(host.split(".")) > 5:
        reasons.append("Unusually many subdomains")

    if reasons:
        return jsonify({
            "status": "Potentially Suspicious",
            "message": "Warning: " + "; ".join(reasons)
        })

    return jsonify({
        "status": "No Basic Warning Detected",
        "message": "No basic suspicious patterns were detected. This does not guarantee the website is safe."
    })


if __name__ == "__main__":
    app.run(debug=True)