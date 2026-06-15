# ── Short-term memory (conversation history) ────────────
class ShortTermMemory:
    def __init__(self):
        self.history = []

    def add_user_message(self, text: str):
        self.history.append({
            "role": "user",
            "content": text
        })

    def add_assistant_message(self, text: str):
        self.history.append({
            "role": "assistant",
            "content": text
        })

    def get_history(self) -> list:
        return self.history.copy()

    def reset(self):
        self.history = []


# ── Working memory (current task state) ────────────────
class WorkingMemory:
    def __init__(self):
        self.state = self._fresh()

    def _fresh(self) -> dict:
        return {
            "intent":                 None,
            "description":            None,
            "analyst":                None,
            "system":                 None,
            "attack_type":            None,
            "severity":               None,
            "risk_score":             None,
            "incident_id":            None,
            "awaiting_confirmation":  False,
            "workflow_state":         "start"
        }

    def update(self, updates: dict):
        self.state.update(updates)

    def get(self) -> dict:
        return self.state.copy()

    def reset(self):
        self.state = self._fresh()


# ── Combined session memory ─────────────────────────────
class SessionMemory:
    def __init__(self):
        self.short_term = ShortTermMemory()
        self.working    = WorkingMemory()

    def reset_all(self):
        self.short_term.reset()
        self.working.reset()