import logging
import os
from datetime import datetime

# ── Log file path ───────────────────────────────────────
LOG_DIR  = os.path.join(os.path.dirname(__file__), "../data")
LOG_PATH = os.path.join(LOG_DIR, "agent.log")

# ── Configure logger ────────────────────────────────────
logger = logging.getLogger("cybersec_agent")
logger.setLevel(logging.INFO)

# avoid duplicate handlers on reload
if not logger.handlers:
    # file handler
    file_handler = logging.FileHandler(LOG_PATH)
    file_handler.setLevel(logging.INFO)

    # console handler (shows in Docker logs)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)

    # format
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

# ── Helper functions ────────────────────────────────────
def log_intent(intent: str):
    logger.info(f"INTENT       | {intent}")

def log_tool_call(tool_name: str, tool_input: dict):
    logger.info(f"TOOL_CALL    | {tool_name} | input={tool_input}")

def log_tool_result(tool_name: str, result: str):
    logger.info(f"TOOL_RESULT  | {tool_name} | result={result}")

def log_error(message: str):
    logger.error(f"ERROR        | {message}")

def log_fallback(reason: str):
    logger.warning(f"FALLBACK     | {reason}")

def log_workflow_state(state: str):
    logger.info(f"WORKFLOW     | state={state}")