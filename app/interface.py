import gradio as gr
from agent import run_agent
from memory import SessionMemory
from tools import get_dashboard_data

# ── Global session memory ───────────────────────────────
session = SessionMemory()

# ── Chat function ───────────────────────────────────────
def chat(user_message: str, chat_history: list):
    if not user_message.strip():
        return "", chat_history

    # add user message to short-term memory
    session.short_term.add_user_message(user_message)

    # get full anthropic-formatted history
    history = session.short_term.get_history()

    # run the agent
    try:
        response, updated_state = run_agent(
            conversation_history=history,
            state=session.working.get()
        )
        if not response:
            response = "I encountered an issue. Please try again."
        session.working.update(updated_state)
    except Exception as e:
        response = f"Error: {str(e)}"

    # add assistant response to short-term memory
    session.short_term.add_assistant_message(response)

    # append to gradio chat history in messages format
    chat_history = chat_history + [
        {"role": "user", "content": user_message},
        {"role": "assistant", "content": response}
    ]

    return "", chat_history

# ── Reset function ──────────────────────────────────────
def reset_session():
    session.reset_all()
    return [], ""


# ── Dashboard HTML builder ──────────────────────────────
def build_dashboard():
    data = get_dashboard_data()

    # evaluation metrics (from your 21-test suite)
    eval_metrics = {
        "Total Tests": 21,
        "Passed": 21,
        "Task Completion": "100%",
        "Tool Selection": "100%",
        "Fallback Accuracy": "100%",
        "Unsafe Actions": 0
    }

    # build attack type bars
    attack_bars = ""
    total = data["total_incidents"] or 1
    for attack, count in data["by_attack_type"].items():
        pct = (count / total) * 100
        attack_bars += f"""
        <div style="margin:8px 0;">
            <div style="display:flex;justify-content:space-between;font-size:14px;color:#ddd;">
                <span>{attack}</span><span>{count} ({pct:.0f}%)</span>
            </div>
            <div style="background:#333;border-radius:6px;height:22px;overflow:hidden;">
                <div style="background:linear-gradient(90deg,#4f8cff,#6ee7ff);width:{pct}%;height:100%;"></div>
            </div>
        </div>"""

    # build severity bars
    sev_colors = {"Low":"#3ddc84","Medium":"#ffd60a","High":"#ff8c42","Critical":"#ff4d4d"}
    sev_bars = ""
    for sev, count in data["by_severity"].items():
        pct = (count / total) * 100
        color = sev_colors.get(sev, "#888")
        sev_bars += f"""
        <div style="margin:8px 0;">
            <div style="display:flex;justify-content:space-between;font-size:14px;color:#ddd;">
                <span>{sev}</span><span>{count} ({pct:.0f}%)</span>
            </div>
            <div style="background:#333;border-radius:6px;height:22px;overflow:hidden;">
                <div style="background:{color};width:{pct}%;height:100%;"></div>
            </div>
        </div>"""

    html = f"""
    <div style="font-family:sans-serif;color:#eee;padding:10px;">
        <h2 style="color:#6ee7ff;">📊 System Dashboard</h2>

        <div style="display:flex;gap:15px;flex-wrap:wrap;margin-bottom:20px;">
            <div style="background:#1e293b;border-radius:12px;padding:18px;min-width:140px;text-align:center;">
                <div style="font-size:32px;font-weight:bold;color:#6ee7ff;">{data['total_incidents']}</div>
                <div style="font-size:13px;color:#aaa;">Total Incidents</div>
            </div>
            <div style="background:#1e293b;border-radius:12px;padding:18px;min-width:140px;text-align:center;">
                <div style="font-size:32px;font-weight:bold;color:#3ddc84;">{data['registered_analysts']}</div>
                <div style="font-size:13px;color:#aaa;">Registered Analysts</div>
            </div>
            <div style="background:#1e293b;border-radius:12px;padding:18px;min-width:140px;text-align:center;">
                <div style="font-size:20px;font-weight:bold;color:#ff8c42;">{data['most_common_attack']}</div>
                <div style="font-size:13px;color:#aaa;">Most Common Attack</div>
            </div>
        </div>

        <div style="display:flex;gap:25px;flex-wrap:wrap;">
            <div style="flex:1;min-width:280px;background:#0f172a;border-radius:12px;padding:18px;">
                <h3 style="color:#6ee7ff;">Incidents by Attack Type</h3>
                {attack_bars or '<p style="color:#888;">No incidents yet.</p>'}
            </div>
            <div style="flex:1;min-width:280px;background:#0f172a;border-radius:12px;padding:18px;">
                <h3 style="color:#6ee7ff;">Incidents by Severity</h3>
                {sev_bars or '<p style="color:#888;">No incidents yet.</p>'}
            </div>
        </div>

        <div style="margin-top:20px;background:#0f172a;border-radius:12px;padding:18px;">
            <h3 style="color:#3ddc84;">✅ Evaluation Suite Results (21 Tests)</h3>
            <div style="display:flex;gap:15px;flex-wrap:wrap;">
                {"".join(f'''
                <div style="background:#1e293b;border-radius:10px;padding:14px;min-width:120px;text-align:center;">
                    <div style="font-size:22px;font-weight:bold;color:#6ee7ff;">{v}</div>
                    <div style="font-size:12px;color:#aaa;">{k}</div>
                </div>''' for k, v in eval_metrics.items())}
            </div>
        </div>
    </div>"""
    return html


# ── Gradio interface ────────────────────────────────────
with gr.Blocks(title="Cybersecurity Triage Assistant", theme=gr.themes.Monochrome()) as demo:

    gr.Markdown("""
    # 🛡️ Cybersecurity Triage Assistant
    **Decision-support system for security analysts.**
    Describe a security event and I will classify it, recommend containment steps, and generate an incident report.
    > ⚠️ This system is for decision support only. All recommendations must be reviewed by a qualified security professional.
    """)

    with gr.Tabs():
        # ── Tab 1: Triage Chat ──────────────────────────
        with gr.Tab("💬 Triage Chat"):
            chatbot = gr.Chatbot(height=500, label="Triage Chat", type="messages")

            with gr.Row():
                msg_box = gr.Textbox(
                    placeholder="Describe the security event here...",
                    label="Your Message",
                    scale=4
                )
                send_btn = gr.Button("Send", variant="primary", scale=1)

            reset_btn = gr.Button("🔄 New Session", variant="secondary")

            send_btn.click(fn=chat, inputs=[msg_box, chatbot], outputs=[msg_box, chatbot])
            msg_box.submit(fn=chat, inputs=[msg_box, chatbot], outputs=[msg_box, chatbot])
            reset_btn.click(fn=reset_session, inputs=[], outputs=[chatbot, msg_box])

        # ── Tab 2: Dashboard ────────────────────────────
        with gr.Tab("📊 Dashboard"):
            dashboard_html = gr.HTML(value=build_dashboard())
            refresh_btn = gr.Button("🔄 Refresh Dashboard", variant="primary")
            refresh_btn.click(fn=build_dashboard, inputs=[], outputs=[dashboard_html])

# ── Entry point ─────────────────────────────────────────
if __name__ == "__main__":
    demo.launch(server_name="0.0.0.0", server_port=7860)