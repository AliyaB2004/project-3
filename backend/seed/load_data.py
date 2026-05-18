import json
import pymysql

try:
    # Connect to MySQL
    conn = pymysql.connect(
        host="localhost",
        user="root",
        password="Apeksha_2004",  # ← replace with your actual MySQL password
        database="security_model"
    )
    cursor = conn.cursor()
    print("✅ Connected successfully!")

    # Clear old data before inserting new ones
    cursor.execute("DELETE FROM controls")
    cursor.execute("DELETE FROM threats")

    # Load controls.json
    with open("controls.json") as f:
        controls = json.load(f)

    for c in controls:
        cursor.execute(
            """
            INSERT INTO controls (id, name, category, effectiveness, mapped_threats)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (c["id"], c["name"], c["category"], c["effectiveness"], json.dumps(c["mapped_threats"]))
        )

    print(f"✅ Inserted {len(controls)} controls successfully.")

    # Load threats.json
    with open("threats.json") as f:
        threats = json.load(f)

    for t in threats:
        cursor.execute(
            """
            INSERT INTO threats (id, name, category, severity, likelihood, impact, impact_rating)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (t["id"], t["name"], t["category"], t["severity"], t["likelihood"], t["impact"], t["impact_rating"])
        )

    print(f"✅ Inserted {len(threats)} threats successfully.")

    # Commit changes and close connection
    conn.commit()
    conn.close()
    print("🎉 All data loaded into MySQL successfully!")

except Exception as e:
    print("❌ Error:", e)
