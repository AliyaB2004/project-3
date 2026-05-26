#!/usr/bin/env python3
import requests
import os


API_BASE = os.getenv("API_BASE", "http://localhost:8001")

response = requests.post(
    f"{API_BASE}/api/ml/unknown-threat",
    json={"name": "ransomware attack encrypting databases"},
    timeout=10,
)

data = response.json()
print("=== UNKNOWN THREAT PREDICTION ===")
print(f"Status: {response.status_code}")
print(f"Input: {data['input_name']}")
print(f"Inferred Severity: {data['inferred_severity_1_10']}/10")
print(f"Inferred Likelihood: {data['inferred_likelihood_1_10']}/10")
print(f"Original Risk: {data['original_risk']}/10")
print(f"Residual Risk: {data['residual_risk']}/10")
print()
print("Top 3 Suggested Controls:")
for ctrl in data["suggested_controls"][:3]:
    print(f"  {ctrl['rank']}. {ctrl['name']}")
    print(
        f"     ML Score: {ctrl['ml_score']}, "
        f"Residual Risk: {ctrl['residual_risk']}, "
        f"Real-World: {ctrl['is_real_world']}"
    )
print()
print("[OK] All output displaying correctly!")
