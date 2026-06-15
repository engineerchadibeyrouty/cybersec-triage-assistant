---
title: Cybersecurity Triage Assistant
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
license: mit
---

# 🛡️ Cybersecurity Triage Assistant

A Dockerized, domain-specific AI agent that helps security analysts triage and respond to cybersecurity incidents. Built for the *Dockerized Domain-Specific AI Agent* course project (Dr. Mohamad Aoude).

## Overview

The agent collects information about a reported security event, classifies the attack type and severity, looks up containment steps from a grounded threat rulebook, asks for confirmation before saving, and generates a formal incident report. It is a **decision-support system**, not an authoritative diagnostic tool — all recommendations must be reviewed by a qualified security professional.

## Architecture

The system is organized into seven layers:

1. **Chat interface** — Gradio web UI
2. **Orchestration** — LangGraph agent workflow (states, routing, stopping conditions)
3. **LLM reasoning core** — Claude Haiku
4. **Tool layer** — six typed tools (classification, lookup, action, reporting, history, statistics)
5. **Memory layer** — short-term (conversation) and working (task state) memory
6. **Data layer** — `threats.json` rulebook and SQLite incident database
7. **Container layer** — Docker image with health check and non-root user

## Tools

| Tool | Type | Purpose |
|------|------|---------|
| `classify_event` | Information/Analysis | Classifies a security event into an attack type and severity |
| `lookup_threat_rules` | Information | Retrieves containment steps and risk score from the rulebook |
| `create_incident` | Action | Saves a confirmed incident to the database (requires confirmation) |
| `generate_report` | Reporting | Produces a structured incident report |
| `check_analyst_history` | Memory (bonus) | Recognizes returning analysts across sessions |
| `get_incident_statistics` | Reporting (bonus) | Aggregates incident statistics for the dashboard |

## Memory

- **Short-term:** preserves the current conversation, including the analyst's name.
- **Working:** tracks current intent, collected fields, pending confirmation, latest tool result, and workflow state.
- **Long-term (bonus):** stores analyst profiles across separate sessions in `analyst_profiles.json`.

## Safety Controls

- Explicit confirmation required before saving any incident.
- All tool arguments validated before execution.
- Deterministic fallback to "Unknown" when classification is uncertain.
- Maximum iteration limit to prevent infinite loops.
- Full logging of intents, tool calls, tool results, errors, and fallbacks.
- Escalation of high/critical incidents to a human analyst.

## Running with Docker

The application runs entirely in Docker. To start it locally:

```bash
docker compose up --build
```

Then open **http://localhost:7860** in your browser.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `ANTHROPIC_API_KEY` | Your Anthropic API key (required). Never commit this to the repository. |

A template is provided in `.env.example`. Create a `.env` file with your real key before running.

## Evaluation

An automated evaluation suite (`app/evaluation.py`) runs 21 documented test cases across all required categories and reports task-completion rate, tool-selection accuracy, fallback accuracy, and unsafe-action count. Current results: **21/21 passing, 100%** across all metrics.

To run the evaluation:

```bash
docker compose exec cybersec-agent python /app/app/evaluation.py
```

## Bonus Features

- **Long-term memory** across separate sessions.
- **Additional tools** (analyst history, incident statistics).
- **Multilingual interaction** (English, Arabic, French).
- **Advanced evaluation dashboard** with live incident statistics and metrics.

## AI Development Tools Declaration

This project was developed with the assistance of AI tools (Claude) for code generation, debugging, and documentation, in accordance with the course's academic rules.