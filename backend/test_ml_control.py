#!/usr/bin/env python3
import requests
import os


API_BASE = os.getenv("API_BASE", "http://localhost:8001")

try:
    response = requests.post(
        f"{API_BASE}/api/ml/unknown-control",
        json={"name": "firewall with DPI"},
        timeout=10,
    )

    data = response.json()
    print("=== UNKNOWN CONTROL PREDICTION ===")
    print("Status:", response.status_code)
    print("\nTop 3 Suggested Threats:")
    for threat in data["suggested_threats"][:3]:
        print(f"  {threat['rank']}. {threat['name']}")
        print(
            f"     ML Score: {threat['ml_score']}, "
            f"Residual Risk: {threat['residual_risk']}, "
            f"Real-World: {threat['is_real_world']}"
        )

    print(
        "\n[OK] All threats have residual_risk calculated:",
        all("residual_risk" in t for t in data["suggested_threats"]),
    )
    print("[OK] All threats have ml_score:", all("ml_score" in t for t in data["suggested_threats"]))
    print(
        "[OK] Sorted by ML score descending:",
        all(
            data["suggested_threats"][i]["ml_score"]
            >= data["suggested_threats"][i + 1]["ml_score"]
            for i in range(len(data["suggested_threats"]) - 1)
        ),
    )

except Exception as e:
    print(f"[ERROR] {e}")
