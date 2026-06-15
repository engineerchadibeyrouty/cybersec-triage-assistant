import json
import sqlite3
import os
from datetime import datetime

# ── paths ──────────────────────────────────────────────
THREATS_PATH = os.path.join(os.path.dirname(__file__), "../data/threats.json")
DB_PATH      = os.path.join(os.path.dirname(__file__), "../data/incidents.db")

# ── database setup ─────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            analyst     TEXT,
            system      TEXT,
            attack_type TEXT,
            severity    TEXT,
            risk_score  INTEGER,
            description TEXT,
            timestamp   TEXT
        )
    """)
    conn.commit()
    conn.close()

# ── Validation helpers ─────────────────────────────────
VALID_SEVERITIES = ["Low", "Medium", "High", "Critical"]

def _validate_non_empty_string(value, field_name):
    if not isinstance(value, str) or not value.strip():
        return f"Invalid {field_name}: must be a non-empty string"
    return None

def _validate_severity(severity):
    if severity not in VALID_SEVERITIES:
        return f"Invalid severity: must be one of {VALID_SEVERITIES}"
    return None

def _validate_risk_score(risk_score):
    if not isinstance(risk_score, int) or not (1 <= risk_score <= 10):
        return "Invalid risk_score: must be an integer between 1 and 10"
    return None

init_db()

# ── tool 1: classify event ─────────────────────────────
def classify_event(description: str) -> dict:
    """
    Matches the event description against known threat keywords.
    Returns attack type and severity. Validates input before execution.
    """
    if not isinstance(description, str) or not description.strip():
        # deterministic fallback for invalid input
        return {
            "status": "validation_failed",
            "threat_id": "T007",
            "attack_type": "Unknown",
            "severity": "Low"
        }

    with open(THREATS_PATH, "r") as f:
        data = json.load(f)

    description_lower = description.lower()

    for threat in data["threats"]:
        for keyword in threat["keywords"]:
            if keyword in description_lower:
                return {
                    "status": "matched",
                    "threat_id": threat["id"],
                    "attack_type": threat["type"],
                    "severity": threat["severity"]
                }

    # fallback to Unknown
    unknown = next(t for t in data["threats"] if t["type"] == "Unknown")
    return {
        "status": "unmatched",
        "threat_id": unknown["id"],
        "attack_type": unknown["type"],
        "severity": unknown["severity"]
    }

# ── tool 2: lookup threat rules ────────────────────────
def lookup_threat_rules(attack_type: str) -> dict:
    """
    Looks up containment steps and risk score for a given attack type.
    Validates input before execution.
    """
    err = _validate_non_empty_string(attack_type, "attack_type")
    if err:
        return {"status": "validation_failed", "errors": [err]}

    with open(THREATS_PATH, "r") as f:
        data = json.load(f)

    for threat in data["threats"]:
        if threat["type"].lower() == attack_type.lower():
            return {
                "status": "found",
                "attack_type": threat["type"],
                "risk_score": threat["risk_score"],
                "containment_steps": threat["containment_steps"],
                "escalate": threat["escalate"]
            }

    return {
        "status": "not_found",
        "message": f"No rules found for attack type: {attack_type}"
    }

# ── tool 3: create incident record ────────────────────
def create_incident(analyst: str, system: str, attack_type: str,
                    severity: str, risk_score: int, description: str) -> dict:
    """
    Saves a confirmed incident into the SQLite database.
    Requires explicit user confirmation before calling.
    Validates all inputs and rejects duplicates.
    """
    # ── validate all arguments before execution ──
    errors = []
    for value, name in [(analyst, "analyst"), (system, "system"),
                        (attack_type, "attack_type"), (description, "description")]:
        err = _validate_non_empty_string(value, name)
        if err:
            errors.append(err)

    sev_err = _validate_severity(severity)
    if sev_err:
        errors.append(sev_err)

    score_err = _validate_risk_score(risk_score)
    if score_err:
        errors.append(score_err)

    if errors:
        return {"status": "validation_failed", "errors": errors}

    # ── duplicate check: same analyst + system + attack_type ──
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id FROM incidents
        WHERE analyst = ? AND system = ? AND attack_type = ?
    """, (analyst, system, attack_type))
    existing = cursor.fetchone()
    if existing:
        conn.close()
        return {
            "status": "duplicate",
            "message": f"A similar incident already exists (ID {existing[0]}) for this analyst, system, and attack type.",
            "existing_incident_id": existing[0]
        }
    conn.close()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO incidents (analyst, system, attack_type, severity, risk_score, description, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (analyst, system, attack_type, severity, risk_score, description, timestamp))
    conn.commit()
    incident_id = cursor.lastrowid
    conn.close()

    return {
        "status": "created",
        "incident_id": incident_id,
        "timestamp": timestamp
    }

# ── tool 4: generate report ────────────────────────────
def generate_report(incident_id: int) -> dict:
    """
    Retrieves an incident from the database and generates a structured report.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return {
            "status": "not_found",
            "message": f"No incident found with ID {incident_id}"
        }

    columns = ["id", "analyst", "system", "attack_type", "severity", "risk_score", "description", "timestamp"]
    incident = dict(zip(columns, row))

    rules = lookup_threat_rules(incident["attack_type"])
    containment = rules.get("containment_steps", ["No steps available"])
    escalate    = rules.get("escalate", True)

    report = f"""
╔══════════════════════════════════════════════════════╗
║           CYBERSECURITY INCIDENT REPORT              ║
╚══════════════════════════════════════════════════════╝

Incident ID   : {incident['id']}
Timestamp     : {incident['timestamp']}
Analyst       : {incident['analyst']}
Affected System: {incident['system']}

── Attack Details ──────────────────────────────────────
Attack Type   : {incident['attack_type']}
Severity      : {incident['severity']}
Risk Score    : {incident['risk_score']} / 10

── Description ─────────────────────────────────────────
{incident['description']}

── Containment Steps ───────────────────────────────────
""" + "\n".join(f"  {i+1}. {step}" for i, step in enumerate(containment)) + f"""

── Escalation ──────────────────────────────────────────
Escalate to Senior Analyst: {"YES ⚠️" if escalate else "NO"}

── Disclaimer ──────────────────────────────────────────
This report is generated by a decision-support system.
All recommendations must be reviewed by a qualified
security professional before action is taken.

╚══════════════════════════════════════════════════════╝
"""

    return {
        "status": "success",
        "incident_id": incident_id,
        "report": report
    }
    # ── tool 5: incident statistics ────────────────────────
def get_incident_statistics() -> dict:
    """
    Computes statistics across all saved incidents:
    total count, breakdown by attack type, and breakdown by severity.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # total incidents
    cursor.execute("SELECT COUNT(*) FROM incidents")
    total = cursor.fetchone()[0]

    # breakdown by attack type
    cursor.execute("SELECT attack_type, COUNT(*) FROM incidents GROUP BY attack_type")
    by_attack_type = {row[0]: row[1] for row in cursor.fetchall()}

    # breakdown by severity
    cursor.execute("SELECT severity, COUNT(*) FROM incidents GROUP BY severity")
    by_severity = {row[0]: row[1] for row in cursor.fetchall()}

    # most common attack type
    most_common = max(by_attack_type, key=by_attack_type.get) if by_attack_type else "None"

    conn.close()

    return {
        "status": "success",
        "total_incidents": total,
        "by_attack_type": by_attack_type,
        "by_severity": by_severity,
        "most_common_attack": most_common
    }
    # ── dashboard data aggregator ──────────────────────────
def get_dashboard_data() -> dict:
    """
    Gathers all data needed for the evaluation/statistics dashboard:
    incident statistics + analyst count.
    """
    stats = get_incident_statistics()

    # count registered analysts from long-term memory
    import json as _json
    ltm_path = os.path.join(os.path.dirname(__file__), "../data/analyst_profiles.json")
    analyst_count = 0
    if os.path.exists(ltm_path):
        try:
            with open(ltm_path, "r", encoding="utf-8") as f:
                profiles = _json.load(f)
                analyst_count = len(profiles)
        except (ValueError, IOError):
            analyst_count = 0

    return {
        "total_incidents": stats["total_incidents"],
        "by_attack_type": stats["by_attack_type"],
        "by_severity": stats["by_severity"],
        "most_common_attack": stats["most_common_attack"],
        "registered_analysts": analyst_count
    }