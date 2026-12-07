"""
Flask Application for Modern Phishing & Scam Detection.

Features:
- Dual-Model Machine Learning (30-feature full model + 9-feature URL-only fallback)
- Modern Threat Intelligence Layer (Brand Impersonation, Cloud Abuse, Punycode, Entropy)
- Composite 0-100 Risk Score & Explainable Security Indicators
- Dedicated Architecture & Operations Documentation Page (/how-it-works)
"""

import os
import pickle
import time
import warnings
from urllib.parse import urlparse

from flask import Flask, render_template, request

# Suppress minor scikit-learn feature name warnings
warnings.filterwarnings("ignore", category=UserWarning)

try:
    import pandas as pd
except ImportError:
    pd = None

from feature_extraction import (
    FEATURE_NAMES,
    HIGH_RISK_TLDS,
    URL_ONLY_FEATURE_NAMES,
    analyze_domain_entropy,
    detect_brand_impersonation,
    detect_cloud_abuse,
    detect_punycode_homograph,
    extract_features,
    extract_url_only_features,
    get_domain_and_root,
    get_suspicious_characteristics,
    normalize_url,
)

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load serialized models using absolute paths for WSGI compatibility
with open(os.path.join(BASE_DIR, "model.pkl"), "rb") as f:
    model = pickle.load(f)

with open(os.path.join(BASE_DIR, "url_model.pkl"), "rb") as f:
    url_model = pickle.load(f)


def to_feature_matrix(feature_row, column_names):
    """Gracefully formats features for scikit-learn with or without pandas."""
    if pd is not None:
        return pd.DataFrame([feature_row], columns=column_names)
    return [feature_row]


def calculate_risk_assessment(url, features, site_reachable, ml_prediction, model_used):
    """
    Combines Machine Learning prediction with Modern Threat Intelligence Layers
    to produce a reliable, modern risk score (0-100) and actionable indicators.
    """
    normalized = normalize_url(url)
    domain, root_domain, subdomains, tld = get_domain_and_root(normalized)
    parsed = urlparse(normalized)

    indicators = []
    risk_score = 0

    # 1. Base ML Contribution
    if ml_prediction == -1:
        # ML model voted Phishing
        risk_score += 55
        indicators.append({
            "title": f"{model_used} Flagged as Malicious",
            "category": "Machine Learning",
            "severity": "high",
            "icon": "cpu",
            "description": f"The Random Forest classifier ({model_used}) identified structural anomalies consistent with phishing datasets."
        })
    else:
        # ML model voted Legitimate
        risk_score += 10
        indicators.append({
            "title": f"{model_used} Classified as Normal",
            "category": "Machine Learning",
            "severity": "safe",
            "icon": "shield-check",
            "description": f"The model features align with legitimate website baselines."
        })

    # 2. Brand Impersonation Layer (Critical)
    brand_findings = detect_brand_impersonation(normalized)
    for b in brand_findings:
        risk_score += 40
        indicators.append({
            "title": f"Brand Spoofing: {b['brand'].title()}",
            "category": "Brand Protection",
            "severity": "critical",
            "icon": "alert-triangle",
            "description": b["detail"]
        })

    # 2B. Raw IP Address Hostname (Critical)
    import ipaddress
    is_raw_ip = False
    try:
        if ipaddress.ip_address(domain):
            is_raw_ip = True
            risk_score += 40
            indicators.append({
                "title": "Raw IP Address Hostname",
                "category": "Network Security",
                "severity": "critical",
                "icon": "server",
                "description": f"URL uses a raw numerical IP ({domain}) instead of a registered domain name, common in malicious campaigns."
            })
    except ValueError:
        pass

    # 2C. User/Password @ Symbol Redirection Trick (Critical)
    if "@" in normalized:
        risk_score += 35
        indicators.append({
            "title": "Credential @ Redirection Trick",
            "category": "URL Obfuscation",
            "severity": "critical",
            "icon": "alert-circle",
            "description": "URL contains an '@' symbol designed to deceive users regarding the actual target host."
        })

    # 3. Cloud Provider Abuse Layer (Critical)
    cloud_finding = detect_cloud_abuse(normalized)
    if cloud_finding:
        risk_score += 35
        indicators.append({
            "title": "Cloud Hosting Credential Lure",
            "category": "Infrastructure",
            "severity": "critical",
            "icon": "cloud-lightning",
            "description": cloud_finding["detail"]
        })

    # 4. Punycode / IDN Homograph Layer (Critical)
    puny_finding = detect_punycode_homograph(domain)
    if puny_finding:
        risk_score += 35
        indicators.append({
            "title": "Punycode Homograph Domain",
            "category": "Domain Identity",
            "severity": "critical",
            "icon": "eye-off",
            "description": puny_finding["detail"]
        })

    # 5. Shannon Entropy / DGA Layer (Medium)
    entropy_finding = analyze_domain_entropy(domain)
    if entropy_finding:
        risk_score += 15
        indicators.append({
            "title": f"High Domain Entropy ({entropy_finding['entropy']} bits)",
            "category": "Domain Identity",
            "severity": "medium",
            "icon": "shuffle",
            "description": entropy_finding["detail"]
        })

    # 6. High-Risk TLD Layer (Medium/High)
    if tld in HIGH_RISK_TLDS:
        risk_score += 20
        indicators.append({
            "title": f"High-Abuse TLD (.{tld})",
            "category": "Domain Reputation",
            "severity": "medium",
            "icon": "flag",
            "description": f"Top-level domain '.{tld}' has a high statistical prevalence in short-lived phishing campaigns."
        })

    # 7. Protocol and Port Checks
    if parsed.scheme.lower() == "http":
        risk_score += 10
        indicators.append({
            "title": "Insecure HTTP Protocol",
            "category": "Network Security",
            "severity": "medium",
            "icon": "lock-open",
            "description": "Transmission is unencrypted. Legitimate authentication portals mandate HTTPS."
        })

    # 8. Unreachable Site Context
    if not site_reachable:
        indicators.append({
            "title": "Host Currently Unreachable",
            "category": "Network Probe",
            "severity": "info",
            "icon": "radio",
            "description": "Direct HTTP request failed or timed out. Scanned using URL-only features & threat intelligence."
        })

    # Bound risk score between 0 and 100
    risk_score = min(max(risk_score, 0), 100)

    # Threshold Classification
    if brand_findings or cloud_finding or puny_finding or is_raw_ip or ("@" in normalized):
        # Any critical modern spoofing override
        verdict = "Phishing"
        risk_level = "High Risk"
        risk_score = max(risk_score, 82)
    elif risk_score >= 60:
        verdict = "Phishing"
        risk_level = "High Risk"
    elif risk_score >= 30:
        verdict = "Suspicious"
        risk_level = "Moderate Risk"
    else:
        verdict = "Legitimate"
        risk_level = "Clean / Safe"

    # Friendly Feature Dictionary for UI Inspector
    feature_dict = []
    if features and len(features) == len(FEATURE_NAMES):
        for name, val in zip(FEATURE_NAMES, features):
            status = "Safe" if val == 1 else ("Suspicious" if val == 0 else "Phishing")
            feature_dict.append({
                "name": name.replace("_", " "),
                "value": val,
                "status": status
            })

    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "indicators": indicators,
        "features_list": feature_dict,
        "brand_spoof_detected": bool(brand_findings),
        "cloud_abuse_detected": bool(cloud_finding),
        "domain": domain,
        "root_domain": root_domain,
        "tld": tld,
    }


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    url = ""
    error = None
    assessment = None
    model_used = None
    site_reachable = None
    elapsed_time = 0

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            error = "Please enter a valid URL to analyze."
        else:
            start_time = time.time()
            try:
                # 1. Extract 30 features and verify reachability
                features, site_reachable = extract_features(url)

                if site_reachable:
                    # 2A. Reachable -> 30-feature Random Forest model
                    X = to_feature_matrix(features, FEATURE_NAMES)
                    prediction = model.predict(X)[0]
                    model_used = "30-Feature Random Forest Model"
                else:
                    # 2B. Unreachable -> 9-feature URL-only Random Forest model
                    url_features = extract_url_only_features(url)
                    X = to_feature_matrix(url_features, URL_ONLY_FEATURE_NAMES)
                    prediction = url_model.predict(X)[0]
                    model_used = "URL-Only Fallback Model"

                # 3. Modern Multi-Layer Threat & Risk Assessment
                assessment = calculate_risk_assessment(
                    url=url,
                    features=features if site_reachable else None,
                    site_reachable=site_reachable,
                    ml_prediction=prediction,
                    model_used=model_used
                )

                result = assessment["verdict"]
                elapsed_time = round(time.time() - start_time, 2)

            except Exception:
                error = "Could not complete URL analysis. Please verify the URL format and try again."

    return render_template(
        "index.html",
        url=url,
        result=result,
        error=error,
        assessment=assessment,
        site_reachable=site_reachable,
        model_used=model_used,
        elapsed_time=elapsed_time
    )


@app.route("/health")
def health():
    return {"status": "ok", "models_loaded": True}, 200


@app.route("/how-it-works")
@app.route("/architecture")
def how_it_works():
    return render_template("how_it_works.html")


@app.route("/api/scan", methods=["GET", "POST"])
def api_scan():
    """
    REST API endpoint for automated phishing scanning and threat intelligence.
    Accepts JSON payload: {"url": "https://..."} or GET ?url=https://...
    """
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form
        url = (data.get("url", "") if data else "").strip()
    else:
        url = request.args.get("url", "").strip()

    if not url:
        return {"status": "error", "message": "Missing 'url' parameter."}, 400

    start_time = time.time()
    try:
        features, site_reachable = extract_features(url)
        if site_reachable:
            X = to_feature_matrix(features, FEATURE_NAMES)
            prediction = model.predict(X)[0]
            model_used = "30-Feature Random Forest Model"
        else:
            url_features = extract_url_only_features(url)
            X = to_feature_matrix(url_features, URL_ONLY_FEATURE_NAMES)
            prediction = url_model.predict(X)[0]
            model_used = "URL-Only Fallback Model"

        assessment = calculate_risk_assessment(
            url=url,
            features=features if site_reachable else None,
            site_reachable=site_reachable,
            ml_prediction=prediction,
            model_used=model_used
        )
        elapsed_time = round(time.time() - start_time, 2)

        return {
            "status": "success",
            "url": url,
            "verdict": assessment["verdict"],
            "risk_score": assessment["risk_score"],
            "risk_level": assessment["risk_level"],
            "site_reachable": site_reachable,
            "model_used": model_used,
            "elapsed_seconds": elapsed_time,
            "indicators": assessment["indicators"],
            "domain_meta": {
                "domain": assessment["domain"],
                "root_domain": assessment["root_domain"],
                "tld": assessment["tld"]
            }
        }
    except Exception:
        return {"status": "error", "message": "Internal analysis error."}, 500


if __name__ == "__main__":
    import logging
    # Suppress werkzeug development server warnings
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")

    print("\n" + "=" * 62, flush=True)
    print("  🛡️  PhishGuard AI — Advanced Threat & Scam Detection", flush=True)
    print(f"  🔗  Live Web Scanner:  http://{host}:{port}", flush=True)
    print(f"  📖  Architecture Docs: http://{host}:{port}/how-it-works", flush=True)
    print(f"  🔌  REST API Endpoint: http://{host}:{port}/api/scan", flush=True)
    print("=" * 62, flush=True)
    print(f"  Server is live and listening on http://{host}:{port}", flush=True)
    print("  Press CTRL+C in this terminal to stop the server.\n", flush=True)

    app.run(host=host, port=port, debug=False, use_reloader=False)
