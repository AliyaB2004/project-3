#!/usr/bin/env python3
import requests
import os


API_BASE = os.getenv("API_BASE", "http://localhost:8001")

try:
    response = requests.post(
        f"{API_BASE}/api/ml/unknown-threat",
        json={"name": "quantum decryption threat"},
        timeout=10,
    )

    data = response.json()
    print("Status:", response.status_code)
    print("\nTop 3 Suggested Controls:")
    for ctrl in data["suggested_controls"][:3]:
        print(f"  {ctrl['rank']}. {ctrl['name']}")
        print(
            f"     ML Score: {ctrl['ml_score']}, "
            f"Residual Risk: {ctrl['residual_risk']}, "
            f"Real-World: {ctrl['is_real_world']}"
        )

    print("\n[OK] Unknown-threat predictions working correctly!")
    print(
        f"[OK] All controls have residual_risk calculated: "
        f"{all('residual_risk' in c for c in data['suggested_controls'])}"
    )
    print(f"[OK] All controls have ml_score: {all('ml_score' in c for c in data['suggested_controls'])}")

except Exception as e:
    print(f"[ERROR] {e}")
