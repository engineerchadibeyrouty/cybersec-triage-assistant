import os
import ast
import anthropic
from typing import TypedDict
from langgraph.graph import StateGraph, END

from tools import (
    classify_event,
    lookup_threat_rules,
    create_incident,
    generate_report,
    get_incident_statistics
)

from logger import (
    log_intent,
    log_tool_call,
    log_tool_result,
    log_error,
    log_fallback,
    log_workflow_state
)
from long_term_memory import (
    get_analyst_profile,
    update_analyst_profile,
    get_returning_greeting
)

# ── Anthropic client ────────────────────────────────────
client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))

# ── System prompt ───────────────────────────────────────
SYSTEM_PROMPT = """
You are a Cybersecurity Triage Assistant helping security analysts investigate and respond to security incidents.

Your job is to:
1. Collect information about the reported security event from the analyst
2. Classify the event type and severity
3. Look up containment steps from the threat rulebook
4. Ask for confirmation before creating an incident record
5. Generate a formal incident report

You have access to these tools:
- classify_event: classify the attack type from a description
- lookup_threat_rules: get containment steps and risk score for an attack type
- create_incident: save the incident to the database (requires confirmation)
- generate_report: generate a formal report for a saved incident
- check_analyst_history: check if an analyst has reported incidents in previous sessions
- get_incident_statistics: get an overview of all reported incidents (totals, breakdowns by type and severity)

When an analyst tells you their name for the first time in a conversation, use check_analyst_history to see if they are a returning user. If they are, greet them by acknowledging their previous activity (e.g. how many incidents they've reported before). This personalizes the experience across sessions.
Rules you must follow:
- Always ask for the analyst's name and affected system before creating an incident
- Always show the containment steps and ask for confirmation before calling create_incident
- Never invent threat information — always use the tools
- If the event is unknown or unclear, say so and escalate to a human analyst
- Always end critical/high severity reports with an escalation warning
- You are a decision-support system, not an authoritative diagnostic system
- CRITICAL: When creating an incident, you MUST use the EXACT severity value returned by the classify_event tool. Never guess or change the severity. The risk_score must come from lookup_threat_rules.

When you need information from the user, ask clearly and wait for their response.

LANGUAGE SUPPORT:
You are multilingual and support English, Arabic, and French. Detect the language the analyst is writing in and respond in that SAME language. If they write in Arabic, respond fully in Arabic. If they write in French, respond fully in French. If they write in English, respond in English. Keep all technical terms (attack types, IP addresses, system names) accurate regardless of language. The incident reports and tool outputs may remain in their structured English format, but your conversational responses must match the analyst's language.
"""

# ── Tool definitions for Claude ─────────────────────────
TOOLS = [
    {
        "name": "classify_event",
        "description": "Classifies a security event description into a known attack type and severity level.",
        "input_schema": {
            "type": "object",
            "properties": {
                "description": {
                    "type": "string",
                    "description": "The analyst's description of the security event"
                }
            },
            "required": ["description"]
        }
    },
    {
        "name": "lookup_threat_rules",
        "description": "Looks up containment steps and risk score for a given attack type from the threat rulebook.",
        "input_schema": {
            "type": "object",
            "properties": {
                "attack_type": {
                    "type": "string",
                    "description": "The attack type to look up"
                }
            },
            "required": ["attack_type"]
        }
    },
    {
        "name": "create_incident",
        "description": "Saves a confirmed incident record to the database. Only call this after explicit user confirmation.",
        "input_schema": {
            "type": "object",
            "properties": {
                "analyst":     {"type": "string"},
                "system":      {"type": "string"},
                "attack_type": {"type": "string"},
                "severity":    {"type": "string"},
                "risk_score":  {"type": "integer"},
                "description": {"type": "string"}
            },
            "required": ["analyst", "system", "attack_type", "severity", "risk_score", "description"]
        }
    },
    {
        "name": "generate_report",
        "description": "Generates a structured incident report for a saved incident using its ID.",
        "input_schema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "integer"}
            },
            "required": ["incident_id"]
        }
    },
    {
        "name": "check_analyst_history",
        "description": "Checks if an analyst has reported incidents in previous sessions and returns their history. Use this when an analyst gives their name, to personalize the interaction.",
        "input_schema": {
            "type": "object",
            "properties": {
                "analyst": {"type": "string", "description": "The analyst's name to look up"}
            },
            "required": ["analyst"]
        }
    },
    {
        "name": "get_incident_statistics",
        "description": "Returns statistics across all reported incidents: total count, breakdown by attack type, breakdown by severity, and the most common attack. Use this when the analyst asks for an overview, summary, or statistics of all incidents.",
        "input_schema": {
            "type": "object",
            "properties": {}
        }
    }
]



# ── LangGraph state ─────────────────────────────────────
class AgentState(TypedDict):
    messages:               list
    attack_type:            str
    severity:               str
    risk_score:             int
    incident_id:            int
    awaiting_confirmation:  bool
    workflow_state:         str
    final_response:         str
    iterations:             int

# ── Tool executor (with logging) ───────────────────────
def execute_tool(tool_name: str, tool_input: dict) -> str:
    log_tool_call(tool_name, tool_input)

    try:
        if tool_name == "classify_event":
            result = classify_event(tool_input["description"])
        elif tool_name == "lookup_threat_rules":
            result = lookup_threat_rules(tool_input["attack_type"])
        elif tool_name == "create_incident":
            result = create_incident(
                analyst=tool_input["analyst"],
                system=tool_input["system"],
                attack_type=tool_input["attack_type"],
                severity=tool_input["severity"],
                risk_score=tool_input["risk_score"],
                description=tool_input["description"]
            )
        elif tool_name == "generate_report":
            result = generate_report(tool_input["incident_id"])
        elif tool_name == "check_analyst_history":
            profile = get_analyst_profile(tool_input["analyst"])
            if profile:
                result = {"status": "returning_analyst", "profile": profile}
            else:
                result = {"status": "new_analyst", "message": "No previous history found for this analyst."}
        elif tool_name == "get_incident_statistics":
            result = get_incident_statistics()
        else:
            result = {"error": f"Unknown tool: {tool_name}"}
            log_error(f"Unknown tool requested: {tool_name}")

        log_tool_result(tool_name, str(result))
        return str(result)

    except Exception as e:
        log_error(f"Tool {tool_name} failed: {str(e)}")
        return str({"error": str(e)})

# ── Node: call the LLM ──────────────────────────────────
def llm_node(state: AgentState) -> AgentState:
    messages = state["messages"]

    try:
        response = client.messages.create(
            model="claude-haiku-4-5",
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            tools=TOOLS,
            messages=messages
        )
    except Exception as e:
        log_error(f"LLM call failed: {str(e)}")
        return {
            **state,
            "final_response": "I encountered an error contacting the reasoning engine. Please try again.",
            "workflow_state": "done"
        }

    updates = {}
    updates["iterations"] = state.get("iterations", 0) + 1

    if response.stop_reason == "tool_use":
        # build assistant message with tool calls
        content_blocks = []
        for block in response.content:
            if block.type == "text":
                content_blocks.append({"type": "text", "text": block.text})
            elif block.type == "tool_use":
                content_blocks.append({
                    "type": "tool_use",
                    "id": block.id,
                    "name": block.name,
                    "input": block.input
                })

        new_messages = messages + [{"role": "assistant", "content": content_blocks}]

        # execute tools
        tool_results = []
        for block in response.content:
            if block.type == "tool_use":
                tool_result = execute_tool(block.name, block.input)

                if block.name == "classify_event":
                    parsed = ast.literal_eval(tool_result)
                    updates["attack_type"]    = parsed.get("attack_type", "")
                    updates["severity"]       = parsed.get("severity", "")
                    updates["workflow_state"] = "classified"
                    log_workflow_state("classified")

                elif block.name == "lookup_threat_rules":
                    parsed = ast.literal_eval(tool_result)
                    updates["risk_score"]             = parsed.get("risk_score", 0)
                    updates["workflow_state"]         = "rules_fetched"
                    updates["awaiting_confirmation"]  = True
                    log_workflow_state("rules_fetched")

                elif block.name == "create_incident":
                    parsed = ast.literal_eval(tool_result)
                    updates["incident_id"]            = parsed.get("incident_id", 0)
                    updates["workflow_state"]         = "incident_created"
                    updates["awaiting_confirmation"]  = False
                    log_workflow_state("incident_created")

                    # ── long-term memory: record the analyst ──
                    if parsed.get("status") == "created":
                        analyst_name = block.input.get("analyst", "")
                        attack = block.input.get("attack_type", "")
                        update_analyst_profile(analyst_name, attack)
                        log_workflow_state(f"long_term_memory_updated for {analyst_name}")

                elif block.name == "generate_report":
                    updates["workflow_state"] = "report_generated"
                    log_workflow_state("report_generated")

                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": tool_result
                })

        new_messages = new_messages + [{"role": "user", "content": tool_results}]
        updates["messages"] = new_messages
        return {**state, **updates}

    else:
        # end turn
        final_text = ""
        for block in response.content:
            if hasattr(block, "text"):
                final_text += block.text

        log_workflow_state("done")
        new_messages = messages + [{"role": "assistant", "content": final_text}]
        return {
            **state,
            "messages": new_messages,
            "final_response": final_text,
            "workflow_state": "done"
        }

# ── Router (with max iteration limit) ──────────────────
MAX_ITERATIONS = 10

def should_continue(state: AgentState) -> str:
    if state.get("workflow_state") == "done":
        return "end"
    if state.get("iterations", 0) >= MAX_ITERATIONS:
        log_fallback(f"Max iterations ({MAX_ITERATIONS}) reached — stopping")
        return "end"
    return "continue"

# ── Build LangGraph ─────────────────────────────────────
def build_graph():
    graph = StateGraph(AgentState)
    graph.add_node("llm", llm_node)
    graph.set_entry_point("llm")
    graph.add_conditional_edges(
        "llm",
        should_continue,
        {
            "continue": "llm",
            "end": END
        }
    )
    return graph.compile()

agent_graph = build_graph()

# ── Public function called by interface.py ──────────────
def run_agent(conversation_history: list, state: dict) -> tuple[str, dict]:
    # log the latest user intent
    if conversation_history:
        last_msg = conversation_history[-1]
        if isinstance(last_msg, dict) and last_msg.get("role") == "user":
            content = last_msg.get("content", "")
            if isinstance(content, str):
                log_intent(content)

    # filter out any invalid messages
    valid_messages = [
        m for m in conversation_history
        if isinstance(m, dict) and "role" in m and "content" in m
    ]

    initial_state: AgentState = {
        "messages":              valid_messages,
        "attack_type":           state.get("attack_type") or "",
        "severity":              state.get("severity") or "",
        "risk_score":            state.get("risk_score") or 0,
        "incident_id":           state.get("incident_id") or 0,
        "awaiting_confirmation": state.get("awaiting_confirmation") or False,
        "workflow_state":        state.get("workflow_state") or "start",
        "final_response":        "",
        "iterations":            0
    }

    try:
        result = agent_graph.invoke(initial_state)
    except Exception as e:
        log_error(f"Agent graph failed: {str(e)}")
        return "I encountered an error processing your request. Please try again.", state

    updated_state = {
        "attack_type":           result.get("attack_type"),
        "severity":              result.get("severity"),
        "risk_score":            result.get("risk_score"),
        "incident_id":           result.get("incident_id"),
        "awaiting_confirmation": result.get("awaiting_confirmation"),
        "workflow_state":        result.get("workflow_state")
    }

    return result.get("final_response", ""), updated_state