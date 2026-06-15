"""
Long-term memory for the Cybersecurity Triage Assistant.
Stores analyst profiles across separate sessions in a JSON file.
This data persists even after the app restarts (via Docker named volume).
"""

import json
import os
from datetime import datetime

# ── Storage path (lives in the persistent data volume) ──
LTM_PATH = os.path.join(os.path.dirname(__file__), "../data/analyst_profiles.json")


# ── Load all profiles ───────────────────────────────────
def _load_profiles() -> dict:
    if not os.path.exists(LTM_PATH):
        return {}
    try:
        with open(LTM_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return {}


# ── Save all profiles ───────────────────────────────────
def _save_profiles(profiles: dict):
    with open(LTM_PATH, "w", encoding="utf-8") as f:
        json.dump(profiles, f, indent=2)


# ── Get a returning analyst's profile ──────────────────
def get_analyst_profile(analyst_name: str) -> dict:
    """
    Returns the stored profile for an analyst, or None if they're new.
    """
    if not analyst_name or not analyst_name.strip():
        return None

    profiles = _load_profiles()
    key = analyst_name.strip().lower()
    return profiles.get(key)


# ── Record an analyst's activity ───────────────────────
def update_analyst_profile(analyst_name: str, attack_type: str = None):
    """
    Creates or updates an analyst profile after they report an incident.
    Tracks total incidents and last seen time.
    """
    if not analyst_name or not analyst_name.strip():
        return

    profiles = _load_profiles()
    key = analyst_name.strip().lower()

    if key not in profiles:
        profiles[key] = {
            "display_name": analyst_name.strip(),
            "total_incidents": 0,
            "first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "attack_types_reported": []
        }

    profiles[key]["total_incidents"] += 1
    profiles[key]["last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if attack_type and attack_type not in profiles[key]["attack_types_reported"]:
        profiles[key]["attack_types_reported"].append(attack_type)

    _save_profiles(profiles)


# ── Build a greeting for returning analysts ────────────
def get_returning_greeting(analyst_name: str) -> str:
    """
    Returns a personalized greeting if the analyst is returning, else empty string.
    """
    profile = get_analyst_profile(analyst_name)
    if not profile:
        return ""

    count = profile["total_incidents"]
    last = profile["last_seen"]
    types = ", ".join(profile["attack_types_reported"]) or "none yet"

    return (
        f"Welcome back, {profile['display_name']}. "
        f"You have reported {count} incident(s) previously. "
        f"Last seen: {last}. "
        f"Attack types you've handled: {types}."
    )