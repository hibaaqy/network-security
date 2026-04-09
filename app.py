from flask import Flask, render_template, jsonify
import json
import os
from collections import Counter, defaultdict
from datetime import datetime

app = Flask(__name__)

# ======================================================
# CONFIG
# ======================================================

# Set this to False when real alerts.json and correlation engine are in place
USE_DEMO_DATA = True

# When USE_DEMO_DATA is False, this will be used
ALERTS_FILE = os.path.join(
    os.path.dirname(__file__),
    '..',
    'correlation_engine',
    'alerts.json'
)

# Very small sample alerts list so the dashboard shows something
DEMO_ALERTS = [
    {
        "timestamp": "2025 11 25 13:40:00",
        "ip": "10.0.0.5",
        "dst_ip": "1.2.3.4",
        "ja3": "demo_ja3_hash_one",
        "score": 85,
        "ti_match": True,
        "ja3_malicious": True,
        "mode": "ja3"
    },
    {
        "timestamp": "2025 11 25 13:41:00",
        "ip": "10.0.0.6",
        "dst_ip": "8.8.8.8",
        "ja3": "demo_ja3_hash_two",
        "score": 45,
        "ti_match": False,
        "ja3_malicious": False,
        "mode": "metadata"
    },
    {
        "timestamp": "2025 11 25 13:42:00",
        "ip": "10.0.0.7",
        "dst_ip": "3.3.3.3",
        "ja3": "demo_ja3_hash_three",
        "score": 92,
        "ti_match": True,
        "ja3_malicious": False,
        "mode": "ti"
    }
]


# ======================================================
# DATA LOADING
# ======================================================

def load_alerts():
    """
    TEMP for Hiba
    Right now this returns DEMO_ALERTS so you can run the dashboard
    without having alerts.json or the correlation engine folder yet

    When your teammate adds the real pipeline:
      1. Put alerts.json in the correlation_engine folder
      2. Change USE_DEMO_DATA above to False
      3. Make sure the ALERTS_FILE path is correct
    """
    if USE_DEMO_DATA:
        return DEMO_ALERTS

    # REAL FILE MODE (for your teammate)
    if not os.path.exists(ALERTS_FILE):
        return []
    with open(ALERTS_FILE) as f:
        return json.load(f)


def parse_time(ts_str):
    """
    Adjust this to match your actual timestamp format.
    Examples:
      "2025 11 25T13:42:10"
      "2025 11 25 13:42:10"
    """
    for fmt in ("%Y %m %dT%H:%M:%S", "%Y %m %d %H:%M:%S", "%Y %m %d %H:%M"):
        try:
            return datetime.strptime(ts_str, fmt)
        except Exception:
            continue
    return None


def classify_risk(score):
    if score is None:
        return "unknown"
    if score < 30:
        return "low"
    if score < 70:
        return "medium"
    return "high"


def get_mode(alert):
    """
    Decide which bucket an alert belongs to:
      metadata
      ti
      ja3
    Adjust field names to match correlation engine output later.
    """
    if alert.get("ja3_malicious") or alert.get("ja3_blacklist"):
        return "ja3"
    if alert.get("ti_match") or alert.get("ti_source"):
        return "ti"
    return alert.get("mode", "metadata")


# ======================================================
# ROUTES
# ======================================================

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/alerts")
def alerts_api():
    alerts = load_alerts()
    return jsonify(alerts)


@app.route("/api/metrics")
def metrics_api():
    alerts = load_alerts()
    if not alerts:
        return jsonify({
            "alerts_per_minute": [],
            "risk_distribution": {},
            "ja3_counts": [],
            "comparison": {},
            "top_malicious_ips": []
        })

    # Alerts per minute
    per_minute_counter = Counter()
    for a in alerts:
        ts_str = a.get("timestamp") or a.get("time")
        dt = parse_time(ts_str) if ts_str else None
        if dt:
            key = dt.strftime("%Y %m %d %H:%M")
            per_minute_counter[key] += 1

    alerts_per_minute = [
        {"minute": k, "count": v}
        for k, v in sorted(per_minute_counter.items())
    ]

    # Risk distribution
    risk_counter = Counter()
    for a in alerts:
        score = a.get("score")
        try:
            score = float(score) if score is not None else None
        except Exception:
            score = None
        bucket = classify_risk(score)
        risk_counter[bucket] += 1

    risk_distribution = risk_counter

    # Suspicious JA3 counts
    ja3_counter = Counter()
    for a in alerts:
        ja3 = a.get("ja3")
        if not ja3:
            continue

        score = a.get("score")
        try:
            score = float(score) if score is not None else 0
        except Exception:
            score = 0

        is_suspicious = a.get("ja3_malicious") or a.get("ja3_blacklist") or score >= 70
        if is_suspicious:
            ja3_counter[ja3] += 1

    ja3_counts = [
        {"ja3": ja3, "count": count}
        for ja3, count in ja3_counter.most_common(10)
    ]

    # Comparison of metadata versus TI versus JA3
    comparison_stats = defaultdict(lambda: {"count": 0, "avg_score": 0.0})
    score_sums = defaultdict(float)

    for a in alerts:
        mode = get_mode(a)
        score = a.get("score")
        try:
            score = float(score) if score is not None else 0
        except Exception:
            score = 0

        comparison_stats[mode]["count"] += 1
        score_sums[mode] += score

    for mode, stats in comparison_stats.items():
        c = stats["count"]
        stats["avg_score"] = score_sums[mode] / c if c else 0.0

    # Top five malicious IPs
    ip_counter = Counter()
    for a in alerts:
        score = a.get("score")
        try:
            score = float(score) if score is not None else 0
        except Exception:
            score = 0

        if score < 70 and not (a.get("ti_match") or a.get("ja3_malicious")):
            continue

        ip = a.get("ip") or a.get("src_ip")
        if ip:
            ip_counter[ip] += 1

    top_malicious_ips = [
        {"ip": ip, "count": count}
        for ip, count in ip_counter.most_common(5)
    ]

    output = {
        "alerts_per_minute": alerts_per_minute,
        "risk_distribution": risk_distribution,
        "ja3_counts": ja3_counts,
        "comparison": comparison_stats,
        "top_malicious_ips": top_malicious_ips
    }

    return jsonify(output)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
