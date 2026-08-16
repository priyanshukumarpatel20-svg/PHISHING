import os
import time
import joblib
import numpy as np
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

from features import extract_features, to_vector, TRUSTED_BRANDS
import blockchain as bc

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")
CORS(app)

MODEL_PATH = os.path.join(BASE_DIR, "model.pkl")
clf = joblib.load(MODEL_PATH)

bc.DB_PATH = os.path.join(BASE_DIR, "phishguard.db")
bc.init_db()


def classify(url: str):
    feats = extract_features(url)
    vec = np.array([to_vector(feats)])
    proba = clf.predict_proba(vec)[0]
    phishing_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])
    risk_score = round(phishing_prob * 100, 1)

    registry_hit = bc.domain_in_registry(feats["_domain"])

    if registry_hit and registry_hit["verdict"] == "phishing":
        verdict = "phishing"
        risk_score = max(risk_score, 97.0)
        reason = "domain_in_blockchain_registry"
    elif feats["is_exact_trusted"]:
        verdict = "legitimate"
        risk_score = min(risk_score, 3.0)
        reason = "exact_match_trusted_brand"
    elif risk_score >= 70:
        verdict = "phishing"
        reason = "ml_model_high_confidence"
    elif risk_score >= 35:
        verdict = "suspicious"
        reason = "ml_model_medium_confidence"
    else:
        verdict = "legitimate"
        reason = "ml_model_low_risk"

    return feats, verdict, risk_score, reason


@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(force=True)
    url = (data or {}).get("url", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400

    feats, verdict, risk_score, reason = classify(url)

    bc.log_check(
        url=url, domain=feats["_domain"], verdict=verdict, risk_score=risk_score,
        closest_brand=feats["_closest_brand"], brand_edit_distance=feats["brand_edit_distance"],
    )

    # Auto-escalate high-confidence phishing into the blockchain registry
    added_to_registry = False
    if verdict == "phishing" and risk_score >= 85 and not bc.domain_in_registry(feats["_domain"]):
        bc.add_block(feats["_domain"], "phishing", risk_score, reporter="AI-Engine")
        added_to_registry = True

    return jsonify({
        "url": url,
        "domain": feats["_domain"],
        "verdict": verdict,
        "risk_score": risk_score,
        "reason": reason,
        "closest_legit_brand": feats["_closest_brand"],
        "brand_edit_distance": feats["brand_edit_distance"],
        "is_ip_address": feats["_is_ip"],
        "signals": {
            "https": bool(feats["has_https"]),
            "suspicious_keywords": feats["suspicious_word_count"],
            "hyphens_in_domain": feats["num_hyphens"],
            "subdomain_count": feats["num_subdomains"],
            "uses_shortener": bool(feats["has_shortener"]),
            "domain_entropy": feats["domain_entropy"],
        },
        "added_to_blockchain_registry": added_to_registry,
    })


@app.route("/api/report", methods=["POST"])
def api_report():
    """Community/analyst manually reports a domain into the registry."""
    data = request.get_json(force=True)
    domain = (data or {}).get("domain", "").strip().lower()
    verdict = (data or {}).get("verdict", "phishing").strip().lower()
    reporter = (data or {}).get("reporter", "anonymous-reporter").strip() or "anonymous-reporter"
    if not domain:
        return jsonify({"error": "domain is required"}), 400
    if verdict not in ("phishing", "legitimate"):
        return jsonify({"error": "verdict must be 'phishing' or 'legitimate'"}), 400

    block = bc.add_block(domain, verdict, 90.0 if verdict == "phishing" else 1.0, reporter=reporter)
    return jsonify({"message": "Block added to registry", "block": block})


@app.route("/api/registry", methods=["GET"])
def api_registry():
    chain = bc.get_chain(limit=300)
    integrity = bc.verify_chain()
    return jsonify({"chain": chain, "integrity": integrity})


@app.route("/api/registry/tamper-test", methods=["POST"])
def api_tamper_test():
    """DEMO-ONLY endpoint: deliberately corrupts one block's stored hash
    so judges can see the integrity check flip from valid -> invalid,
    then restores it. Shows *why* the chain structure matters."""
    conn = bc.get_db()
    row = conn.execute("SELECT * FROM ledger ORDER BY idx ASC LIMIT 1").fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "registry is empty, add a block first"}), 400

    original_hash = row["block_hash"]
    conn.execute("UPDATE ledger SET block_hash = ? WHERE idx = ?", ("TAMPERED" + original_hash[8:], row["idx"]))
    conn.commit()
    conn.close()
    corrupted_result = bc.verify_chain()

    conn = bc.get_db()
    conn.execute("UPDATE ledger SET block_hash = ? WHERE idx = ?", (original_hash, row["idx"]))
    conn.commit()
    conn.close()
    restored_result = bc.verify_chain()

    return jsonify({
        "message": "Simulated a tamper attempt on block #1, then restored it.",
        "while_tampered": corrupted_result,
        "after_restore": restored_result,
    })


@app.route("/api/stats", methods=["GET"])
def api_stats():
    stats = bc.get_stats()
    stats["integrity"] = bc.verify_chain()
    return jsonify(stats)


@app.route("/api/trusted-brands", methods=["GET"])
def api_trusted_brands():
    return jsonify({"brands": TRUSTED_BRANDS})


# ---- Serve frontend ----
@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:path>")
def static_files(path):
    return send_from_directory(FRONTEND_DIR, path)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
