"""
ENHANCED ML ENGINE — CyberGuard v2
=====================================
For unknown threats/controls:
  - Top 5 suggestions = mix of real-world + dataset
  - Position 1-2: Real-world standard controls (hardcoded industry knowledge)
  - Position 3-5: Best matches from dataset using multi-keyword ML scoring

Models: RF + XGBoost + Ensemble + LinearRegression + KMeans
"""

import os, joblib
import numpy as np
import pandas as pd
from sqlalchemy.orm import Session
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LinearRegression
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score
from xgboost import XGBClassifier

MODEL_DIR  = os.path.join(os.path.dirname(__file__), "..", "ml_models")
os.makedirs(MODEL_DIR, exist_ok=True)

RF_PATH        = os.path.join(MODEL_DIR, "rf_classifier.pkl")
XGB_PATH       = os.path.join(MODEL_DIR, "xgb_classifier.pkl")
ENSEMBLE_PATH  = os.path.join(MODEL_DIR, "ensemble_classifier.pkl")
REG_PATH       = os.path.join(MODEL_DIR, "regressor.pkl")
KM_PATH        = os.path.join(MODEL_DIR, "kmeans.pkl")
SCALER_PATH    = os.path.join(MODEL_DIR, "scaler.pkl")
CTRL_FEAT_PATH = os.path.join(MODEL_DIR, "control_features.pkl")
THR_FEAT_PATH  = os.path.join(MODEL_DIR, "threat_features.pkl")


def _risk_label(severity: int, likelihood: int) -> int:
    w = (severity * likelihood) / 10
    if w >= 8: return 5
    if w >= 6: return 4
    if w >= 4: return 3
    if w >= 2: return 2
    return 1


# ── REAL WORLD KNOWLEDGE BASE ─────────────────────────────────────
# Industry standard: for each threat keyword pattern,
# what are the REAL WORLD controls used (name + effectiveness estimate)
# Sources: OWASP, NIST, MITRE ATT&CK, CIS Controls, ISO 27001
REAL_WORLD_THREAT_CONTROLS = {
    "quantum": [
        {"name": "Post-Quantum Cryptography (NIST PQC Standard)", "effectiveness": 95, "source": "NIST PQC"},
        {"name": "Quantum-Safe PKI / Certificate Upgrade",         "effectiveness": 92, "source": "NIST"},
    ],
    "ransomware": [
        {"name": "Immutable Offline Backup (3-2-1 Rule)",          "effectiveness": 95, "source": "CISA"},
        {"name": "Anti-Ransomware EDR with Rollback",              "effectiveness": 90, "source": "MITRE"},
    ],
    "phish": [
        {"name": "DMARC + DKIM + SPF Email Authentication",        "effectiveness": 90, "source": "NIST"},
        {"name": "Security Awareness + Phishing Simulation",       "effectiveness": 82, "source": "CIS"},
    ],
    "sql": [
        {"name": "Parameterized Queries / Prepared Statements",    "effectiveness": 98, "source": "OWASP"},
        {"name": "Web Application Firewall (OWASP Ruleset)",       "effectiveness": 88, "source": "OWASP"},
    ],
    "xss": [
        {"name": "Content Security Policy (CSP) Headers",          "effectiveness": 92, "source": "OWASP"},
        {"name": "Output Encoding (OWASP Encoding Library)",       "effectiveness": 90, "source": "OWASP"},
    ],
    "ddos": [
        {"name": "Cloud DDoS Scrubbing Service (Cloudflare/AWS Shield)", "effectiveness": 95, "source": "NIST"},
        {"name": "Anycast Traffic Distribution + CDN",             "effectiveness": 88, "source": "CIS"},
    ],
    "zero-day": [
        {"name": "Virtual Patching via WAF",                       "effectiveness": 85, "source": "NIST"},
        {"name": "Threat Intelligence Feed + Rapid Patch Process", "effectiveness": 83, "source": "CISA"},
    ],
    "zero day": [
        {"name": "Virtual Patching via WAF",                       "effectiveness": 85, "source": "NIST"},
        {"name": "Threat Intelligence Feed + Rapid Patch Process", "effectiveness": 83, "source": "CISA"},
    ],
    "supply chain": [
        {"name": "Software Bill of Materials (SBOM)",              "effectiveness": 88, "source": "CISA"},
        {"name": "Vendor Security Assessment + Code Signing",      "effectiveness": 85, "source": "NIST"},
    ],
    "insider": [
        {"name": "User and Entity Behaviour Analytics (UEBA)",     "effectiveness": 87, "source": "NIST"},
        {"name": "Privileged Access Management + Just-In-Time",    "effectiveness": 90, "source": "CIS"},
    ],
    "cloud misconfig": [
        {"name": "Cloud Security Posture Management (CSPM)",       "effectiveness": 90, "source": "CIS"},
        {"name": "Policy as Code (OPA/Sentinel)",                  "effectiveness": 85, "source": "NIST"},
    ],
    "kubernetes": [
        {"name": "Kubernetes RBAC + Network Policies",             "effectiveness": 88, "source": "CIS K8s"},
        {"name": "Pod Security Standards + OPA Gatekeeper",        "effectiveness": 85, "source": "NIST"},
    ],
    "container": [
        {"name": "Container Image Scanning (Trivy/Snyk)",          "effectiveness": 87, "source": "CIS"},
        {"name": "Runtime Container Security (Falco/eBPF)",        "effectiveness": 85, "source": "NIST"},
    ],
    "credential": [
        {"name": "FIDO2 Passwordless Authentication",              "effectiveness": 95, "source": "FIDO Alliance"},
        {"name": "Secrets Management Vault (HashiCorp/AWS SM)",    "effectiveness": 90, "source": "NIST"},
    ],
    "privilege escalat": [
        {"name": "Privileged Access Management (PAM)",             "effectiveness": 92, "source": "CIS"},
        {"name": "Least Privilege + Just-In-Time Access",          "effectiveness": 90, "source": "NIST"},
    ],
    "golden ticket": [
        {"name": "Kerberos Hardening + Protected Users Group",     "effectiveness": 90, "source": "Microsoft"},
        {"name": "Privileged Access Workstation (PAW)",            "effectiveness": 88, "source": "NIST"},
    ],
    "mitm": [
        {"name": "Mutual TLS (mTLS) + Certificate Pinning",        "effectiveness": 93, "source": "NIST"},
        {"name": "HTTP Strict Transport Security (HSTS)",          "effectiveness": 88, "source": "OWASP"},
    ],
    "social engineer": [
        {"name": "Multi-Factor Authentication (FIDO2)",            "effectiveness": 92, "source": "NIST"},
        {"name": "Phishing Simulation + Awareness Training",       "effectiveness": 80, "source": "CIS"},
    ],
    "deepfake": [
        {"name": "Deepfake Detection AI (Microsoft/AWS Rekognition)", "effectiveness": 82, "source": "Industry"},
        {"name": "Liveness Detection + Biometric Verification",    "effectiveness": 85, "source": "ISO 30107"},
    ],
    "ai model": [
        {"name": "Adversarial Robustness Testing (IBM ART)",       "effectiveness": 83, "source": "NIST AI RMF"},
        {"name": "ML Model Monitoring + Drift Detection",          "effectiveness": 85, "source": "NIST AI RMF"},
    ],
    "prompt inject": [
        {"name": "LLM Input Validation + Output Filtering",        "effectiveness": 82, "source": "OWASP LLM"},
        {"name": "AI Red Teaming + Guardrails",                    "effectiveness": 80, "source": "NIST AI RMF"},
    ],
    "scada": [
        {"name": "OT/IT Air Gap Network Separation",               "effectiveness": 95, "source": "IEC 62443"},
        {"name": "Industrial Firewall + Protocol Inspection",      "effectiveness": 90, "source": "NIST ICS"},
    ],
    "firmware": [
        {"name": "Secure Boot + TPM 2.0 Attestation",             "effectiveness": 92, "source": "NIST"},
        {"name": "Firmware Signing + Integrity Verification",      "effectiveness": 90, "source": "UEFI Forum"},
    ],
    
    "iot": [
        {"name": "IoT Device Authentication + PKI",               "effectiveness": 85, "source": "NIST IoT"},
        {"name": "Network Segmentation for IoT Devices",          "effectiveness": 88, "source": "CIS"},
    ],
    "blockchain": [
        {"name": "Smart Contract Formal Verification (CertiK)",    "effectiveness": 90, "source": "Industry"},
        {"name": "Multi-sig Wallet + Time-lock Transactions",      "effectiveness": 87, "source": "Industry"},
    ],
    "reentrancy": [
        {"name": "Checks-Effects-Interactions Pattern",            "effectiveness": 95, "source": "Ethereum.org"},
        {"name": "Reentrancy Guard (OpenZeppelin)",                "effectiveness": 93, "source": "OpenZeppelin"},
    ],
    "malware": [
        {"name": "Next-Gen Antivirus (NGAV) + EDR",               "effectiveness": 90, "source": "CIS"},
        {"name": "Application Allowlisting (Microsoft AppLocker)", "effectiveness": 88, "source": "NIST"},
    ],
    "fileless": [
        {"name": "Memory-Based EDR (CrowdStrike/SentinelOne)",    "effectiveness": 88, "source": "MITRE"},
        {"name": "PowerShell Constrained Language Mode",           "effectiveness": 85, "source": "Microsoft"},
    ],
    "bgp": [
        {"name": "RPKI Route Origin Validation",                  "effectiveness": 88, "source": "RIPE NCC"},
        {"name": "BGP Route Filtering + Prefix Lists",            "effectiveness": 85, "source": "NIST"},
    ],
    "cryptojack": [
        {"name": "Endpoint Detection + Process Monitoring",       "effectiveness": 85, "source": "CISA"},
        {"name": "Browser Script Blocking + CSP Headers",         "effectiveness": 82, "source": "OWASP"},
    ],
    "ssrf": [
        {"name": "Egress Firewall + Network Segmentation",        "effectiveness": 88, "source": "OWASP"},
        {"name": "IMDSv2 Enforcement on Cloud Instances",         "effectiveness": 90, "source": "AWS/GCP/Azure"},
    ],
    "overflow": [
        {"name": "Memory-Safe Languages (Rust/Go)",               "effectiveness": 95, "source": "NIST"},
        {"name": "ASLR + Stack Canaries + DEP",                   "effectiveness": 88, "source": "CIS"},
    ],
    "api": [
        {"name": "API Security Gateway + Rate Limiting",          "effectiveness": 87, "source": "OWASP API"},
        {"name": "OAuth 2.0 + OpenID Connect + mTLS",             "effectiveness": 85, "source": "OWASP API"},
    ],
}

# Real-world controls for unknown controls → what threats they cover
REAL_WORLD_CONTROL_THREATS = {
    "quantum": [
        {"name": "Quantum Decryption of RSA/ECC Keys",   "severity": 10, "likelihood": 2, "category": "Vulnerability"},
        {"name": "Break TLS/HTTPS Encryption",           "severity": 9,  "likelihood": 2, "category": "Network"},
    ],
    "firewall": [
        {"name": "DDoS / Network Flood Attack",          "severity": 8,  "likelihood": 8, "category": "Network"},
        {"name": "Unauthorized Port/Service Access",     "severity": 7,  "likelihood": 7, "category": "Network"},
    ],
    "mfa": [
        {"name": "Credential Stuffing Attack",           "severity": 7,  "likelihood": 8, "category": "Identity"},
        {"name": "Phishing / Password Theft",            "severity": 7,  "likelihood": 9, "category": "Social"},
    ],
    "encryption": [
        {"name": "Data Exfiltration at Rest",            "severity": 9,  "likelihood": 6, "category": "Data"},
        {"name": "Insider Data Theft",                   "severity": 9,  "likelihood": 5, "category": "Human"},
    ],
    "waf": [
        {"name": "SQL Injection Attack",                 "severity": 9,  "likelihood": 8, "category": "Web"},
        {"name": "Cross-Site Scripting (XSS)",           "severity": 7,  "likelihood": 8, "category": "Web"},
    ],
    "edr": [
        {"name": "Fileless Malware Execution",           "severity": 8,  "likelihood": 6, "category": "Endpoint"},
        {"name": "Living off the Land Attack",           "severity": 8,  "likelihood": 7, "category": "Endpoint"},
    ],
    "siem": [
        {"name": "Undetected Persistent Threat",         "severity": 9,  "likelihood": 5, "category": "Governance"},
        {"name": "Insufficient Audit Logging",           "severity": 6,  "likelihood": 7, "category": "Governance"},
    ],
    "dlp": [
        {"name": "Sensitive Data Exfiltration",          "severity": 9,  "likelihood": 6, "category": "Data"},
        {"name": "Insider Data Theft",                   "severity": 9,  "likelihood": 5, "category": "Human"},
    ],
    "pam": [
        {"name": "Privilege Escalation Attack",          "severity": 9,  "likelihood": 6, "category": "Identity"},
        {"name": "Golden Ticket / DCSync Attack",        "severity": 10, "likelihood": 4, "category": "Identity"},
    ],
    "cspm": [
        {"name": "Cloud Misconfiguration Attack",        "severity": 8,  "likelihood": 7, "category": "Cloud"},
        {"name": "S3 Bucket Exposure",                   "severity": 8,  "likelihood": 7, "category": "Cloud"},
    ],
    "zero trust": [
        {"name": "Lateral Movement Attack",              "severity": 8,  "likelihood": 6, "category": "Network"},
        {"name": "Privilege Escalation",                 "severity": 9,  "likelihood": 6, "category": "Identity"},
    ],
    "ids": [
        {"name": "Network Intrusion Attempt",            "severity": 8,  "likelihood": 7, "category": "Network"},
        {"name": "Botnet C2 Communication",              "severity": 8,  "likelihood": 7, "category": "Network"},
    ],
    "backup": [
        {"name": "Ransomware Data Encryption",           "severity": 10, "likelihood": 6, "category": "Endpoint"},
        {"name": "Intentional Data Destruction",         "severity": 9,  "likelihood": 4, "category": "Data"},
    ],
    "sbom": [
        {"name": "Supply Chain Package Injection",       "severity": 9,  "likelihood": 5, "category": "ThirdParty"},
        {"name": "Dependency Confusion Attack",          "severity": 8,  "likelihood": 5, "category": "ThirdParty"},
    ],
}

# ── KEYWORD PROFILES ──────────────────────────────────────────────
# Format: keyword: (severity, likelihood, category, category_score)
KEYWORD_PROFILES = {
    "quantum":          (9,3,"Vulnerability",10), "post-quantum":    (9,3,"Vulnerability",10),
    "cryptograph":      (8,4,"Application",9),    "encryption":      (8,5,"Application",9),
    "decrypt":          (8,5,"Application",9),    "cipher":          (7,4,"Application",8),
    "rsa":              (8,4,"Application",9),    "certificate":     (8,5,"Network",8),
    "tls":              (7,5,"Network",8),         "ssl":             (7,6,"Network",8),
    "pki":              (8,4,"Network",8),         "key management":  (7,5,"Application",9),
    "sql":              (9,8,"Web",10),            "xss":             (7,8,"Web",10),
    "csrf":             (6,7,"Web",10),            "inject":          (8,8,"Web",9),
    "web":              (6,7,"Web",9),             "http":            (5,6,"Web",8),
    "xxe":              (8,6,"Web",9),             "ssrf":            (8,7,"Web",9),
    "path traversal":   (7,7,"Web",9),             "clickjack":       (5,7,"Web",8),
    "template inject":  (8,6,"Web",9),             "file upload":     (8,7,"Web",9),
    "api":              (7,7,"API",10),            "graphql":         (7,6,"API",10),
    "rest":             (6,6,"API",9),             "webhook":         (6,6,"API",9),
    "rate limit":       (5,8,"API",8),             "token":           (7,6,"API",8),
    "cloud":            (8,7,"Cloud",10),          "aws":             (8,6,"Cloud",10),
    "azure":            (8,6,"Cloud",10),          "gcp":             (8,6,"Cloud",10),
    "s3 bucket":        (8,7,"Cloud",10),          "kubernetes":      (9,5,"Cloud",10),
    "container":        (8,5,"Cloud",9),           "docker":          (7,5,"Cloud",9),
    "rbac":             (8,6,"Cloud",9),           "etcd":            (9,5,"Cloud",10),
    "k8s":              (9,5,"Cloud",10),          "misconfigur":     (7,7,"Cloud",8),
    "network":          (6,7,"Network",9),         "dns":             (7,6,"Network",9),
    "ddos":             (7,8,"Network",10),        "mitm":            (9,6,"Network",10),
    "vpn":              (7,6,"Network",8),         "bgp":             (9,4,"Network",10),
    "arp":              (7,6,"Network",9),         "sniff":           (7,7,"Network",9),
    "port scan":        (4,9,"Network",8),         "syn flood":       (7,7,"Network",9),
    "botnet":           (8,7,"Network",9),
    "identity":         (8,7,"Identity",9),        "auth":            (8,7,"Identity",9),
    "password":         (7,8,"Identity",9),        "credential":      (7,8,"Identity",9),
    "mfa":              (7,7,"Identity",8),        "brute":           (6,8,"Identity",8),
    "privilege":        (9,6,"Identity",9),        "golden ticket":   (10,4,"Identity",10),
    "pass the hash":    (8,6,"Identity",10),       "kerberos":        (9,5,"Identity",10),
    "active directory": (9,5,"Identity",10),       "sim swap":        (8,6,"Identity",9),
    "oauth":            (7,6,"Identity",8),        "ldap":            (7,6,"Identity",9),
    "social engineer":  (7,8,"Social",10),         "phish":           (7,9,"Social",10),
    "spear phish":      (8,7,"Social",10),         "whaling":         (9,5,"Social",10),
    "vishing":          (7,7,"Social",10),         "smishing":        (7,7,"Social",10),
    "bec":              (9,6,"Social",10),         "business email":  (9,6,"Social",10),
    "deepfake":         (8,5,"AI",9),              "qr code":         (6,6,"Social",8),
    "malware":          (8,7,"Endpoint",10),       "ransomware":      (10,6,"Endpoint",10),
    "rootkit":          (9,5,"Endpoint",10),       "fileless":        (8,6,"Endpoint",10),
    "backdoor":         (10,5,"Endpoint",10),      "keylogger":       (8,6,"Endpoint",10),
    "cryptojack":       (7,6,"Endpoint",9),        "process inject":  (8,5,"Endpoint",10),
    "dll inject":       (8,5,"Endpoint",10),       "living off":      (8,7,"Endpoint",10),
    "worm":             (8,7,"Endpoint",10),       "trojan":          (8,6,"Endpoint",10),
    "artificial intel": (8,5,"AI",10),             "machine learning":(8,5,"AI",10),
    "neural":           (8,4,"AI",9),              "llm":             (8,6,"AI",10),
    "prompt inject":    (8,6,"AI",10),             "model poison":    (9,4,"AI",10),
    "adversarial":      (7,5,"AI",9),              "data poison":     (8,4,"AI",9),
    "hardware":         (8,4,"Hardware",10),       "firmware":        (9,4,"Hardware",10),
    "iot":              (8,6,"Hardware",10),       "side channel":    (7,4,"Hardware",10),
    "cold boot":        (8,3,"Physical",10),       "physical":        (7,4,"Physical",9),
    "rfid":             (7,5,"Physical",10),       "usb":             (6,7,"Physical",10),
    "evil maid":        (9,3,"Physical",10),
    "blockchain":       (7,4,"Blockchain",10),     "smart contract":  (8,5,"Blockchain",10),
    "defi":             (8,5,"Blockchain",10),     "reentrancy":      (9,4,"Blockchain",10),
    "flash loan":       (8,4,"Blockchain",10),
    "scada":            (10,3,"Infrastructure",10),"ics":             (10,3,"Infrastructure",10),
    "industrial":       (9,3,"Infrastructure",10), "power grid":      (9,3,"Infrastructure",10),
    "medical device":   (9,3,"Infrastructure",10),
    "supply chain":     (9,5,"ThirdParty",10),     "vendor":          (7,5,"ThirdParty",9),
    "npm":              (8,6,"ThirdParty",10),     "pypi":            (8,6,"ThirdParty",10),
    "dependency":       (7,6,"ThirdParty",9),      "ci/cd":           (8,6,"ThirdParty",10),
    "exfiltrat":        (9,6,"Data",9),            "data theft":      (9,6,"Data",9),
    "data breach":      (9,6,"Data",9),            "data leak":       (8,6,"Data",9),
    "remote code":      (9,7,"Vulnerability",9),   "rce":             (9,7,"Vulnerability",9),
    "zero-day":         (10,4,"Vulnerability",10), "zero day":        (10,4,"Vulnerability",10),
    "exploit":          (8,6,"Vulnerability",8),   "overflow":        (8,5,"Application",9),
    "insider":          (8,5,"Human",9),           "recon":           (4,9,"Reconnaissance",8),
}

CATEGORY_CONTROL_PRIORITY = {
    "Vulnerability":  ["C148","C149","C235","C068","C043","C014","C057","C255","C030","C085"],
    "Application":    ["C148","C235","C041","C086","C075","C069","C234","C236","C224","C225"],
    "Network":        ["C007","C043","C199","C200","C177","C168","C092","C149","C062","C061"],
    "Web":            ["C001","C002","C003","C091","C094","C095","C092","C218","C219","C163"],
    "API":            ["C016","C098","C099","C211","C210","C017","C096","C100","C212","C252"],
    "Cloud":          ["C031","C064","C101","C102","C103","C104","C105","C208","C203","C204"],
    "Identity":       ["C005","C006","C077","C134","C135","C136","C215","C216","C198","C217"],
    "Social":         ["C052","C081","C082","C083","C164","C013","C249","C250","C130","C133"],
    "Endpoint":       ["C011","C025","C065","C161","C162","C056","C080","C226","C227","C228"],
    "AI":             ["C049","C151","C152","C153","C154","C130","C133","C151","C152","C049"],
    "Hardware":       ["C055","C040","C139","C140","C141","C235","C236","C124","C243","C244"],
    "Physical":       ["C116","C117","C055","C047","C139","C140","C119","C124","C243","C244"],
    "Blockchain":     ["C050","C146","C147","C225","C226","C050","C146","C147","C050","C147"],
    "Infrastructure": ["C142","C143","C144","C145","C241","C242","C243","C240","C079","C182"],
    "ThirdParty":     ["C037","C088","C089","C106","C107","C108","C109","C221","C222","C223"],
    "Data":           ["C036","C068","C066","C156","C158","C159","C160","C155","C245","C246"],
    "Human":          ["C058","C192","C193","C013","C081","C083","C191","C190","C249","C250"],
    "Reconnaissance": ["C111","C110","C029","C096","C113","C085","C019","C063","C111","C085"],
}

RELATED_CATS = {
    "Vulnerability":  ["Application","Network","Web","Endpoint"],
    "Application":    ["Web","Vulnerability","Identity"],
    "Network":        ["Infrastructure","Cloud","Endpoint"],
    "Identity":       ["Application","Web","Cloud","Social"],
    "Cloud":          ["Network","Infrastructure","Identity"],
    "Social":         ["Human","Identity"],
    "Endpoint":       ["Network","Application","Data"],
    "AI":             ["Application","Data"],
    "Hardware":       ["Physical","Infrastructure"],
    "Physical":       ["Hardware","Infrastructure"],
    "Blockchain":     ["Application","Network"],
    "Infrastructure": ["Network","Hardware"],
    "ThirdParty":     ["Application","Cloud","Vulnerability"],
    "Data":           ["Cloud","Application","Identity","Endpoint"],
    "Human":          ["Social","Identity"],
    "Reconnaissance": ["Network","Web"],
}


def _extract_features_from_text(text: str) -> dict:
    t          = text.lower()
    severity   = 5
    likelihood = 5
    cat_scores = {}
    for kw, (sev, like, cat, cscore) in KEYWORD_PROFILES.items():
        if kw in t:
            severity   = max(severity,   sev)
            likelihood = max(likelihood, like)
            cat_scores[cat] = cat_scores.get(cat, 0) + cscore
    if cat_scores:
        category = max(cat_scores, key=cat_scores.get)
    else:
        category = "Vulnerability" if any(w in t for w in ["attack","hack","exploit","threat","breach"]) else "Web"
    return {
        "severity":      min(severity, 10),
        "likelihood":    min(likelihood, 10),
        "category":      category,
        "impact_rating": _risk_label(min(severity,10), min(likelihood,10)),
        "cat_scores":    cat_scores
    }


def _get_realworld_controls(threat_name: str) -> list:
    """
    Returns up to 2 real-world controls for the given threat name.
    Checks all keyword patterns against the input.
    """
    t = threat_name.lower()
    for kw, controls in REAL_WORLD_THREAT_CONTROLS.items():
        if kw in t:
            return controls[:2]
    return []


def _get_realworld_threats(control_name: str) -> list:
    """
    Returns up to 2 real-world threats for the given control name.
    """
    t = control_name.lower()
    for kw, threats in REAL_WORLD_CONTROL_THREATS.items():
        if kw in t:
            return threats[:2]
    return []


THREAT_CONTROL_KEYWORDS = {
    "ransomware": ["backup", "recovery", "immutable", "offline", "rollback", "ransomware", "edr", "malware"],
    "malware": ["malware", "edr", "endpoint", "allowlisting", "application control", "sandbox"],
    "phish": ["dmarc", "dkim", "spf", "awareness", "training", "mfa", "fido"],
    "sql": ["parameterized", "prepared", "waf", "input validation", "database"],
    "xss": ["csp", "encoding", "sanitization", "waf", "input validation"],
    "ddos": ["ddos", "scrubbing", "cdn", "anycast", "rate limiting"],
    "credential": ["mfa", "fido", "passwordless", "secrets", "vault", "pam"],
    "cloud": ["cspm", "cloud", "policy", "configuration", "segmentation"],
    "supply chain": ["sbom", "vendor", "signing", "dependency", "software composition"],
}


def _keyword_relevance(text: str, candidate_name: str, candidate_category: str, inferred_category: str, is_real_world: bool = False) -> float:
    """Return a 0-10 relevance score using keyword overlap plus category affinity."""
    text_l = text.lower()
    name_l = candidate_name.lower()
    matched_profile = []
    for trigger, keywords in THREAT_CONTROL_KEYWORDS.items():
        if trigger in text_l:
            matched_profile.extend(keywords)

    text_tokens = {token for token in text_l.replace("/", " ").replace("-", " ").split() if len(token) > 2}
    name_tokens = {token for token in name_l.replace("/", " ").replace("-", " ").split() if len(token) > 2}
    overlap = len(text_tokens & name_tokens)
    profile_hits = sum(1 for keyword in matched_profile if keyword in name_l)

    relevance = min(10.0, profile_hits * 2.4 + overlap * 1.2)
    if "ransomware" in text_l and any(keyword in name_l for keyword in ["backup", "recovery", "immutable", "offline", "rollback"]):
        relevance = 10.0
    if candidate_category == inferred_category:
        relevance += 1.5
    elif candidate_category in RELATED_CATS.get(inferred_category, []):
        relevance += 0.8
    if is_real_world:
        relevance += 1.0
    return round(min(10.0, relevance), 1)


def _category_affinity(candidate_category: str, inferred_category: str) -> float:
    if candidate_category == inferred_category:
        return 10.0
    if candidate_category in RELATED_CATS.get(inferred_category, []):
        return 7.0
    return 4.0


def _control_priority_score(effectiveness_pct: float, relevance: float, category_score: float, confidence_pct: float) -> float:
    effectiveness_score = effectiveness_pct / 10
    risk_reduction_score = effectiveness_score
    confidence_score = confidence_pct / 10
    return round(
        effectiveness_score * 0.34
        + relevance * 0.30
        + risk_reduction_score * 0.18
        + category_score * 0.12
        + confidence_score * 0.06,
        2,
    )


def _resilience_priority_bonus(threat_text: str, control_name: str) -> float:
    name_l = control_name.lower()
    threat_l = threat_text.lower()
    if "ransomware" in threat_l:
        has_backup = "backup" in name_l
        has_recovery = "recovery" in name_l
        if has_backup and has_recovery:
            return 1.65
        if any(keyword in name_l for keyword in ["immutable", "offline", "disaster recovery"]):
            return 0.85
        if "rollback" in name_l or "ransomware" in name_l:
            return 0.65
    return 0.0


def _threat_priority_score(threat_risk: float, relevance: float, category_score: float, effectiveness_pct: float) -> float:
    effectiveness_score = effectiveness_pct / 10
    return round(
        threat_risk * 0.34
        + relevance * 0.28
        + category_score * 0.18
        + effectiveness_score * 0.20,
        2,
    )


def _build_df(db: Session) -> pd.DataFrame:
    from models.threat import Threat
    from models.control import Control
    threats  = db.query(Threat).all()
    controls = db.query(Control).all()
    rows = []
    for t in threats:
        mapped   = [c for c in controls if t.id in (c.mapped_threats or [])]
        max_eff  = max((c.effectiveness for c in mapped), default=0)
        num_ctrl = len(mapped)
        raw      = t.severity * t.likelihood
        residual = raw * (1 - max_eff / 100)
        rows.append({"severity": t.severity, "likelihood": t.likelihood,
                     "impact_rating": t.impact_rating, "max_eff": max_eff,
                     "residual": residual, "num_controls": num_ctrl,
                     "raw_risk": raw, "label": _risk_label(t.severity, t.likelihood)})
    return pd.DataFrame(rows)


def _build_control_features(db: Session) -> pd.DataFrame:
    from models.control import Control
    from models.threat import Threat
    controls = db.query(Control).all()
    threats  = db.query(Threat).all()
    thr_map  = {t.id: t for t in threats}
    rows = []
    for c in controls:
        mt      = [thr_map[tid] for tid in (c.mapped_threats or []) if tid in thr_map]
        avg_sev = float(np.mean([t.severity for t in mt])) if mt else 5
        rows.append({"id": c.id, "name": c.name, "category": c.category,
                     "effectiveness": c.effectiveness,
                     "avg_threat_sev": avg_sev, "num_threats": len(mt)})
    return pd.DataFrame(rows)


def _build_threat_features(db: Session) -> pd.DataFrame:
    from models.threat import Threat
    from models.control import Control
    threats  = db.query(Threat).all()
    controls = db.query(Control).all()
    rows = []
    for t in threats:
        mc      = [c for c in controls if t.id in (c.mapped_threats or [])]
        avg_eff = float(np.mean([c.effectiveness for c in mc])) if mc else 50
        rows.append({"id": t.id, "name": t.name, "category": t.category,
                     "severity": t.severity, "likelihood": t.likelihood,
                     "impact_rating": t.impact_rating, "avg_ctrl_eff": avg_eff,
                     "num_controls": len(mc)})
    return pd.DataFrame(rows)


def models_exist() -> bool:
    return all(os.path.exists(p) for p in [
        RF_PATH, XGB_PATH, ENSEMBLE_PATH, REG_PATH,
        KM_PATH, SCALER_PATH, CTRL_FEAT_PATH, THR_FEAT_PATH
    ])


def train_all(db: Session):
    print("=" * 55)
    print("Training RF + XGBoost + Ensemble + LR + KMeans...")
    df    = _build_df(db)
    feats = ["severity","likelihood","impact_rating","max_eff","residual","num_controls","raw_risk"]
    X     = df[feats].values
    y     = df["label"].values
    scaler = StandardScaler()
    X_s    = scaler.fit_transform(X)
    joblib.dump(scaler, SCALER_PATH)

    rf = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1)
    rf.fit(X_s, y)
    joblib.dump(rf, RF_PATH)
    print(f"  RF accuracy: {accuracy_score(y, rf.predict(X_s))*100:.1f}%")

    y_xgb = y - 1
    xgb = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                         subsample=0.8, colsample_bytree=0.8,
                         eval_metric="mlogloss", random_state=42, verbosity=0)
    xgb.fit(X_s, y_xgb)
    joblib.dump(xgb, XGB_PATH)
    print(f"  XGB accuracy: {accuracy_score(y_xgb, xgb.predict(X_s))*100:.1f}%")

    joblib.dump({"rf": rf, "xgb": xgb, "scaler": scaler}, ENSEMBLE_PATH)
    reg = LinearRegression()
    reg.fit(df[["severity","likelihood"]].values, df["residual"].values)
    joblib.dump(reg, REG_PATH)
    km = KMeans(n_clusters=4, random_state=42, n_init=10)
    km.fit(X_s)
    joblib.dump(km, KM_PATH)
    joblib.dump(_build_control_features(db), CTRL_FEAT_PATH)
    joblib.dump(_build_threat_features(db),  THR_FEAT_PATH)
    print("All 5 models trained and saved.")
    print("=" * 55)


def _load():
    return (joblib.load(ENSEMBLE_PATH), joblib.load(REG_PATH),
            joblib.load(KM_PATH), joblib.load(SCALER_PATH))


def _ensemble_predict(ensemble: dict, X_s: np.ndarray):
    rf, xgb    = ensemble["rf"], ensemble["xgb"]
    rf_proba   = rf.predict_proba(X_s)[0]
    rf_classes = list(rf.classes_)
    xgb_proba  = xgb.predict_proba(X_s)[0]
    combined   = {}
    for i, cls in enumerate(rf_classes):
        combined[cls] = (rf_proba[i] + (xgb_proba[i] if i < len(xgb_proba) else 0)) / 2
    best  = max(combined, key=combined.get)
    conf  = round(combined[best] * 100, 1)
    probs = {str(k): round(v*100,1) for k,v in combined.items()}
    return int(best), conf, probs


def predict_threat(db: Session, threat_id: str) -> dict:
    from models.threat import Threat
    from models.control import Control
    if not models_exist(): train_all(db)
    ensemble, reg, km, scaler = _load()
    t = db.query(Threat).filter(Threat.id == threat_id).first()
    if not t: return {}
    controls = db.query(Control).all()
    mapped   = [c for c in controls if t.id in (c.mapped_threats or [])]
    max_eff  = max((c.effectiveness for c in mapped), default=0)
    raw      = t.severity * t.likelihood
    residual = raw * (1 - max_eff / 100)
    X_s = scaler.transform(np.array([[t.severity, t.likelihood, t.impact_rating,
                                       max_eff, residual, len(mapped), raw]]))
    level, conf, probs = _ensemble_predict(ensemble, X_s)
    cluster = int(km.predict(X_s)[0])
    cmap    = {0:"Critical Zone",1:"High Risk",2:"Medium Risk",3:"Low Risk"}
    return {"threat_id": t.id, "threat_name": t.name, "ml_risk_level": level,
            "ml_confidence_pct": conf, "cluster_name": cmap.get(cluster,"Unknown"),
            "residual_risk": round(residual,1), "probability_1_5": level,
            "model_used": "Ensemble (RF+XGBoost)", "all_class_probs": probs}


def predict_unknown_threat(db: Session, threat_name: str) -> dict:
    """
    Hybrid recommendation with ML-driven scoring:
      - All controls scored by ML logic (both real-world and dataset)
      - Sorted in descending order by ML score
      - All controls include residual_risk calculation
    """
    if not models_exist(): train_all(db)
    ensemble, reg, km, scaler = _load()

    feats      = _extract_features_from_text(threat_name)
    sev, like  = feats["severity"], feats["likelihood"]
    imp, cat   = feats["impact_rating"], feats["category"]
    cat_scores = feats.get("cat_scores", {})
    raw        = sev * like

    from models.control import Control
    controls   = db.query(Control).all()
    avg_eff    = float(np.mean([c.effectiveness for c in controls]))
    residual   = raw * (1 - avg_eff / 100)
    n_ctrl     = len([c for c in controls if c.category == cat])

    X_s = scaler.transform(np.array([[sev, like, imp, avg_eff, residual, n_ctrl, raw]]))
    level, conf, probs = _ensemble_predict(ensemble, X_s)
    cluster = int(km.predict(X_s)[0])
    cmap    = {0:"Critical Zone",1:"High Risk",2:"Medium Risk",3:"Low Risk"}

    original_risk = (sev * like) / 10  # 0-10 scale
    priority_ids = CATEGORY_CONTROL_PRIORITY.get(cat, [])
    
    # ── Collect and score ALL controls (real-world + dataset) with ML logic ──
    all_scored = []
    
    # Real-world controls
    rw_controls = _get_realworld_controls(threat_name)
    for idx, rw in enumerate(rw_controls, start=1):
        relevance = _keyword_relevance(threat_name, rw["name"], cat, cat, is_real_world=True)
        category_score = _category_affinity(cat, cat)
        ml_score = _control_priority_score(rw["effectiveness"], relevance, category_score, conf) + _resilience_priority_bonus(threat_name, rw["name"])
        residual_risk = original_risk * (1 - rw["effectiveness"] / 100)
        risk_reduction = ((original_risk - residual_risk) / original_risk * 100) if original_risk > 0 else 0
        
        all_scored.append({
            "ml_score": ml_score,
            "rank": 0,  # Will be reassigned after sorting
            "id": f"RW-{idx}",
            "name": rw["name"],
            "category": cat,
            "effectiveness": round(rw["effectiveness"] / 10, 1),
            "effectiveness_1_5": round(rw["effectiveness"] / 20),
            "residual_risk": round(residual_risk, 1),
            "risk_reduction": round(risk_reduction / 10, 1),
            "risk_reduction_pct": round(risk_reduction, 1),
            "probability": round(min(100, 50 + rw["effectiveness"] * 0.5), 1),
            "relevance_score": relevance,
            "category_alignment": category_score,
            "source": rw.get("source", "Industry Standard"),
            "is_real_world": True
        })
    
    # Dataset controls
    for c in controls:
        # ML-based scoring logic on the same 0-10 scale as real-world controls.
        relevance = _keyword_relevance(threat_name, c.name, c.category, cat)
        if c.id in priority_ids:
            priority_rank = priority_ids.index(c.id) if isinstance(priority_ids, list) else 0
            relevance = max(relevance, 8.0 - priority_rank * 0.35)
        category_score = _category_affinity(c.category, cat)
        ml_score = _control_priority_score(c.effectiveness, relevance, category_score, conf) + _resilience_priority_bonus(threat_name, c.name)
        residual_risk = original_risk * (1 - c.effectiveness / 100)
        risk_reduction = ((original_risk - residual_risk) / original_risk * 100) if original_risk > 0 else 0
        
        all_scored.append({
            "ml_score": ml_score,
            "rank": 0,  # Will be reassigned after sorting
            "id": c.id,
            "name": c.name,
            "category": c.category,
            "effectiveness": round(c.effectiveness / 10, 1),
            "effectiveness_1_5": round(c.effectiveness / 20),
            "residual_risk": round(residual_risk, 1),
            "risk_reduction": round(risk_reduction / 10, 1),
            "risk_reduction_pct": round(risk_reduction, 1),
            "probability": round(min(100, 50 + c.effectiveness * 0.5), 1),
            "relevance_score": relevance,
            "category_alignment": category_score,
            "source": "Dataset",
            "is_real_world": False
        })
    
    # Sort by ML score in descending order
    all_scored.sort(key=lambda x: x["ml_score"], reverse=True)
    
    # Assign ranks and limit to top 5
    final_controls = []
    top_controls = all_scored[:5]
    max_score = max((item["ml_score"] for item in top_controls), default=10) or 10
    for idx, item in enumerate(top_controls):
        item["rank"] = idx + 1
        item["ml_score"] = round(min(10.0, (item["ml_score"] / max_score) * 10), 2)
        final_controls.append(item)

    return {
        "input_name": threat_name, "is_known": False,
        "inferred_category": cat, "category_scores": cat_scores,
        "inferred_severity": sev, "inferred_likelihood": like,
        "inferred_severity_1_10": round(sev, 1),
        "inferred_likelihood_1_10": round(like, 1),
        "original_risk": round(original_risk, 1),
        "residual_risk": round(residual / 10, 1),
        "ml_risk_level": level, "ml_confidence_pct": conf,
        "ml_confidence_1_10": round(conf / 10, 1),
        "cluster_name": cmap.get(cluster,"Unknown"), "probability_1_5": level,
        "model_used": "Ensemble (RF+XGBoost) + Real-World Knowledge Base",
        "suggested_controls": final_controls
    }


def predict_unknown_control(db: Session, control_name: str) -> dict:
    """
    Hybrid recommendation with ML-driven scoring:
      - All threats scored by ML logic (both real-world and dataset)
      - Sorted in descending order by ML score
      - All threats include residual_risk calculation
    """
    if not models_exist(): train_all(db)

    feats      = _extract_features_from_text(control_name)
    cat        = feats["category"]
    cat_scores = feats.get("cat_scores", {})

    # Infer control effectiveness using ML-based heuristics
    t_lower = control_name.lower()
    eff = 75
    if any(w in t_lower for w in ["hsm","fido2","quantum-safe","post-quantum","hardware security"]):
        eff = 92
    elif any(w in t_lower for w in ["pam","mfa","backup","zero trust","encryption","firewall"]):
        eff = 88
    elif any(w in t_lower for w in ["waf","ids","ips","edr","siem","dlp","xdr","soar"]):
        eff = 85
    elif any(w in t_lower for w in ["training","policy","audit","review","awareness"]):
        eff = 72

    from models.threat import Threat
    from services.risk_engine import get_risk_weight, get_risk_level, weight_to_prob_1_5
    threats = db.query(Threat).all()

    # ── Collect and score ALL threats (real-world + dataset) with ML logic ──
    all_scored = []
    
    # Real-world threats
    rw_threats = _get_realworld_threats(control_name)
    for idx, rw in enumerate(rw_threats, start=1):
        threat_risk = (rw["severity"] * rw["likelihood"]) / 10
        relevance = _keyword_relevance(control_name, rw["name"], rw["category"], cat, is_real_world=True)
        category_score = _category_affinity(rw["category"], cat)
        ml_score = _threat_priority_score(threat_risk, relevance, category_score, eff)
        residual_risk_threat = threat_risk * (1 - eff / 100)
        risk_reduction = ((threat_risk - residual_risk_threat) / threat_risk * 100) if threat_risk > 0 else 0
        
        all_scored.append({
            "ml_score": ml_score,
            "rank": 0,  # Will be reassigned after sorting
            "id": f"RW-{idx}",
            "name": rw["name"],
            "category": rw["category"],
            "severity": rw["severity"],
            "likelihood": rw["likelihood"],
            "severity_1_10": round(rw["severity"], 1),
            "likelihood_1_10": round(rw["likelihood"], 1),
            "impact": f"Real-world threat that {control_name} is designed to mitigate",
            "impact_rating": _risk_label(rw["severity"], rw["likelihood"]),
            "risk_weight": round(threat_risk, 1),
            "residual_risk": round(residual_risk_threat, 1),
            "risk_reduction": round(risk_reduction / 10, 1),
            "risk_reduction_pct": round(risk_reduction, 1),
            "risk_level": "CRITICAL" if rw["severity"] >= 8 else "HIGH" if rw["severity"] >= 6 else "MEDIUM",
            "probability_1_5": _risk_label(rw["severity"], rw["likelihood"]),
            "probability": round(min(100, rw["likelihood"] * 10), 1),
            "relevance_score": relevance,
            "category_alignment": category_score,
            "source": "Real-World Knowledge",
            "is_real_world": True
        })
    
    # Dataset threats
    priority_ids = CATEGORY_CONTROL_PRIORITY.get(cat, [])
    for t in threats:
        threat_risk = (t.severity * t.likelihood) / 10
        relevance = _keyword_relevance(control_name, t.name, t.category, cat)
        category_score = _category_affinity(t.category, cat)
        ml_score = _threat_priority_score(threat_risk, relevance, category_score, eff)
        residual_risk_threat = threat_risk * (1 - eff / 100)
        risk_reduction = ((threat_risk - residual_risk_threat) / threat_risk * 100) if threat_risk > 0 else 0
        
        all_scored.append({
            "ml_score": ml_score,
            "rank": 0,  # Will be reassigned after sorting
            "id": t.id,
            "name": t.name,
            "category": t.category,
            "severity": t.severity,
            "likelihood": t.likelihood,
            "severity_1_10": round(t.severity, 1),
            "likelihood_1_10": round(t.likelihood, 1),
            "impact": t.impact,
            "impact_rating": t.impact_rating,
            "risk_weight": get_risk_weight(t),
            "residual_risk": round(residual_risk_threat, 1),
            "risk_reduction": round(risk_reduction / 10, 1),
            "risk_reduction_pct": round(risk_reduction, 1),
            "risk_level": get_risk_level(get_risk_weight(t)),
            "probability_1_5": weight_to_prob_1_5(get_risk_weight(t)),
            "probability": round(min(100, t.likelihood * 10), 1),
            "relevance_score": relevance,
            "category_alignment": category_score,
            "source": "Dataset",
            "is_real_world": False
        })
    
    # Sort by ML score in descending order
    all_scored.sort(key=lambda x: x["ml_score"], reverse=True)
    
    # Assign ranks and limit to top 5
    final_threats = []
    for idx, item in enumerate(all_scored[:5]):
        item["rank"] = idx + 1
        item["ml_score"] = round(item["ml_score"], 2)
        final_threats.append(item)

    return {
        "input_name": control_name, "is_known": False,
        "inferred_category": cat, "category_scores": cat_scores,
        "inferred_effectiveness": eff, "effectiveness_1_5": round(eff/20),
        "inferred_effectiveness_1_10": round(eff / 10, 1),
        "model_used": "Multi-Keyword Scoring + Real-World Knowledge Base",
        "suggested_threats": final_threats
    }


def auto_save_unknown_threat(db: Session, threat_name: str, prediction: dict) -> dict:
    from models.threat import Threat
    from models.control import Control
    existing = db.query(Threat).filter(Threat.name.ilike(f"%{threat_name}%")).first()
    if existing:
        return {"status": "already_exists", "id": existing.id, "name": existing.name}
    count  = db.query(Threat).count()
    new_id = f"T{count + 1:03d}"
    cat    = prediction.get("inferred_category", "Web")
    sev    = prediction.get("inferred_severity", 5)
    like   = prediction.get("inferred_likelihood", 5)
    imp    = prediction.get("probability_1_5", 3)
    impact_templates = {
        "Vulnerability":"Unknown vulnerability exploited causing system compromise and data breach",
        "Application":  "Application-level attack exploiting logic flaws for unauthorised access",
        "Network":      "Network-level attack disrupting communications and exposing sensitive data",
        "Cloud":        "Cloud infrastructure compromised leading to data exposure",
        "Identity":     "Identity-based attack granting unauthorised access to protected resources",
        "Social":       "Social manipulation bypasses technical controls through human deception",
        "Endpoint":     "Endpoint compromised allowing persistent access and lateral movement",
        "AI":           "AI system manipulated to produce incorrect or malicious outputs",
        "Hardware":     "Hardware-level compromise bypasses software security controls",
        "Physical":     "Physical access exploited to install implants or extract data",
        "Blockchain":   "Blockchain exploit causing financial or data loss",
        "Infrastructure":"Critical infrastructure disrupted causing operational harm",
        "ThirdParty":   "Third-party component compromised introducing downstream risk",
        "Data":         "Sensitive data exfiltrated causing regulatory and business impact",
        "Human":        "Human insider exploits trusted access to steal or sabotage assets",
        "Reconnaissance":"Reconnaissance maps attack surface enabling future exploitation",
    }
    from models.threat import Threat as ThreatModel
    new_t = ThreatModel(id=new_id, name=threat_name, category=cat, severity=sev,
                         likelihood=like, impact_rating=imp,
                         impact=impact_templates.get(cat,"Unknown threat causing system damage"))
    db.add(new_t)
    # map only dataset controls (not real-world ones)
    dataset_ctrl_ids = [
        c["id"] for c in prediction.get("suggested_controls", [])
        if not str(c.get("id", "")).startswith("RW")
    ]
    for cid in dataset_ctrl_ids:
        ctrl = db.query(Control).filter(Control.id == cid).first()
        if ctrl:
            mt = list(ctrl.mapped_threats or [])
            if new_id not in mt:
                mt.append(new_id)
                ctrl.mapped_threats = mt
    db.commit()
    return {"status":"saved","id":new_id,"name":threat_name,
            "category":cat,"severity":sev,"likelihood":like,
            "mapped_to_controls":dataset_ctrl_ids}


def auto_save_unknown_control(db: Session, control_name: str, prediction: dict) -> dict:
    from models.control import Control
    existing = db.query(Control).filter(Control.name.ilike(f"%{control_name}%")).first()
    if existing:
        return {"status":"already_exists","id":existing.id,"name":existing.name}
    count   = db.query(Control).count()
    new_id  = f"C{count + 1:03d}"
    cat     = prediction.get("inferred_category","Web")
    eff     = prediction.get("inferred_effectiveness",75)
    # map only dataset threats
    thr_ids = [
        t["id"] for t in prediction.get("suggested_threats", [])
        if not str(t.get("id", "")).startswith("RW")
    ]
    from models.control import Control as ControlModel
    new_c = ControlModel(id=new_id, name=control_name, category=cat,
                          effectiveness=eff, mapped_threats=thr_ids)
    db.add(new_c)
    db.commit()
    return {"status":"saved","id":new_id,"name":control_name,
            "category":cat,"effectiveness":eff,"mapped_threats":thr_ids}


def ml_trend(db: Session) -> list:
    from models.threat import Threat
    if not models_exist(): train_all(db)
    _, reg, _, _ = _load()
    threats  = db.query(Threat).all()
    avg_sev  = float(np.mean([t.severity   for t in threats]))
    avg_like = float(np.mean([t.likelihood for t in threats]))
    months   = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    result   = []
    for i, m in enumerate(months):
        sv = min(10., avg_sev + i*.05)
        lk = min(10., avg_like + i*.03)
        raw  = float(reg.predict([[sv, lk]])[0])
        ctrl = raw * max(.3, .85 - i*.008)
        result.append({"month":m,"raw_risk":round(min(max(raw,5),95),1),
                        "controlled_risk":round(min(max(ctrl,2),raw),1)})
    return result


def ml_clusters(db: Session) -> list:
    from models.threat import Threat
    from models.control import Control
    if not models_exist(): train_all(db)
    ensemble, _, km, scaler = _load()
    threats  = db.query(Threat).all()
    controls = db.query(Control).all()
    cmap     = {0:"Critical Zone",1:"High Risk",2:"Medium Risk",3:"Low Risk"}
    result   = []
    for t in threats:
        mapped   = [c for c in controls if t.id in (c.mapped_threats or [])]
        max_eff  = max((c.effectiveness for c in mapped), default=0)
        raw      = t.severity * t.likelihood
        residual = raw * (1 - max_eff / 100)
        X_s      = scaler.transform(np.array([[t.severity,t.likelihood,t.impact_rating,
                                               max_eff,residual,len(mapped),raw]]))
        cluster  = int(km.predict(X_s)[0])
        level, conf, _ = _ensemble_predict(ensemble, X_s)
        result.append({"id":t.id,"name":t.name,"severity":t.severity,
                        "likelihood":t.likelihood,"residual":round(residual,1),
                        "cluster":cluster,"cluster_name":cmap.get(cluster,"Unknown"),
                        "probability_1_5":level,"confidence_pct":conf})
    return result
