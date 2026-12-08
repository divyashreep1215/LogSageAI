import json
import os
import sqlite3

import streamlit as st
from dotenv import load_dotenv

from logsage.ai import DEFAULT_MODEL, investigate_with_groq
from logsage.database import MAX_INPUT_CHARS, delete_investigation, list_investigations, save_investigation
from logsage.parser import parse_log

load_dotenv()
st.set_page_config(page_title="LogSage AI", page_icon="⌁", layout="wide")
st.markdown("""<style>
:root, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
  background-color: #0b1220;
  color: #f1f5f9;
}
.block-container { max-width: 1180px; padding-top: 2rem; }
section[data-testid="stSidebar"], section[data-testid="stSidebar"] > div {
  background-color: #101a2b;
  color: #f1f5f9;
}
/* Streamlit markdown and ordinary text */
.stApp, .stApp p, .stApp span, .stApp label, .stApp li,
.stApp h1, .stApp h2, .stApp h3, .stApp h4, .stApp h5, .stApp h6,
.stApp [data-testid="stMarkdownContainer"],
.stApp [data-testid="stMarkdownContainer"] p,
.stApp [data-testid="stMarkdownContainer"] li,
.stApp [data-testid="stMarkdownContainer"] strong,
.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stWidgetLabel"] {
  color: #e2e8f0;
}
.stApp h1, .stApp h2, .stApp h3, .stApp h4 { color: #f8fafc; }
.stApp [data-testid="stCaptionContainer"] { color: #cbd5e1; }
/* Inputs, text areas, selects, dropdown menus and placeholders */
.stApp input, .stApp textarea,
.stApp [data-baseweb="input"] input,
.stApp [data-baseweb="textarea"] textarea,
.stApp [data-baseweb="select"] input,
.stApp [data-baseweb="select"] div,
.stApp [role="listbox"], .stApp [role="option"],
.stApp [data-baseweb="menu"] *, .stApp [data-baseweb="popover"] * {
  color: #f1f5f9 !important;
  background-color: #111c2e;
}
.stApp input::placeholder, .stApp textarea::placeholder,
.stApp [data-baseweb="input"] input::placeholder,
.stApp [data-baseweb="textarea"] textarea::placeholder {
  color: #aebed2 !important;
  opacity: 1;
}
.stApp input:disabled, .stApp textarea:disabled,
.stApp [aria-disabled="true"], .stApp [data-disabled="true"] {
  color: #b7c4d5 !important;
  opacity: 1;
}
.stApp input, .stApp textarea, .stApp [data-baseweb="select"] > div {
  border-color: #52647c;
}
.stApp input:focus, .stApp textarea:focus,
.stApp [data-baseweb="select"] > div:focus-within {
  outline: 2px solid #93c5fd;
  outline-offset: 1px;
}
/* Buttons, tabs, expanders and upload controls */
.stApp button, .stApp [role="tab"], .stApp [data-testid="stFileUploader"] button {
  color: #f1f5f9 !important;
}
.stApp button:not(:disabled) { background-color: #1b2a40; border-color: #52647c; }
.stApp button:disabled { color: #b7c4d5 !important; opacity: 1; }
.stApp [role="tab"][aria-selected="true"] { color: #bfdbfe !important; }
.stApp [data-testid="stExpander"] summary,
.stApp [data-testid="stExpander"] summary *,
.stApp [data-testid="stFileUploader"],
.stApp [data-testid="stFileUploader"] * { color: #e2e8f0 !important; }
.stApp [data-testid="stExpander"] { background-color: #111c2e; border-color: #40516a; }
/* Metrics, alerts, code and history data */
[data-testid="stMetric"] { background: #121d30; border: 1px solid #40516a; padding: 16px; border-radius: 12px; }
[data-testid="stMetric"] label, [data-testid="stMetricValue"], [data-testid="stMetricDelta"] { color: #f1f5f9 !important; }
.stApp [data-testid="stAlert"] p, .stApp [data-testid="stAlert"] span { color: #f1f5f9 !important; }
.stApp pre, .stApp code { color: #e2e8f0; background-color: #111c2e; }
.stApp table, .stApp th, .stApp td { color: #e2e8f0; }
</style>""", unsafe_allow_html=True)
st.title("⌁ LogSage AI")
st.caption("Local first error investigation · Rule based analysis stays on this machine")

if st.sidebar.button("＋ New investigation", use_container_width=True):
    st.session_state.pop("result", None)
    st.session_state["Workspace"] = "Investigate"
page = st.sidebar.radio("Workspace", ["Dashboard", "Investigate", "History"], key="Workspace")
try:
    history = list_investigations()
except sqlite3.Error as exc:
    history = []
    st.error(f"Could not read investigation history: {exc}")

if page == "Dashboard":
    st.subheader("Investigation dashboard")
    a, b, c = st.columns(3)
    a.metric("Investigations", len(history))
    b.metric("High / critical", sum(row["severity"] in ("High", "Critical") for row in history))
    c.metric("Latest", history[0]["created_at"] if history else "—")
    st.markdown("### Recent investigations")
    if history:
        for row in history[:8]:
            st.markdown(f"**{row['error_type']}** · {row['severity']} · {row['created_at']} · {row['source']}")
    else:
        st.info("No investigations yet. Open Investigate to analyze your first log.")

elif page == "Investigate":
    st.subheader("Analyze an error log")
    samples = {
        "Python · missing module": "Traceback (most recent call last):\n  File \"app.py\", line 4, in <module>\n    import fastapi\nModuleNotFoundError: No module named 'fastapi'",
        "Python · type error": "Traceback (most recent call last):\n  File \"/srv/api.py\", line 42, in total\n    return amount + tax\nTypeError: can only concatenate str (not \"float\") to str",
        "JavaScript · type error": "TypeError: Cannot read properties of undefined (reading 'email')\n    at renderProfile (src/profile.js:28:19)",
        "Database · connection refused": "psycopg2.OperationalError: could not connect to server: Connection refused\nIs the server running on host \"localhost\" and accepting TCP/IP connections on port 5432?",
        "HTTP · server error": "2025-01-14 10:15:02 ERROR GET /api/orders 500 Internal Server Error\nrequest_id=ab91 duration_ms=830",
    }
    example = st.selectbox("Load an example", ["Choose an example"] + list(samples), key="example_choice")
    if example != st.session_state.get("_previous_example"):
        if example != "Choose an example":
            st.session_state["log_input"] = samples[example]
        st.session_state["_previous_example"] = example

    uploaded = st.file_uploader("Upload a .txt or .log file", type=["txt", "log"], key="uploaded_log")
    upload_signature = (uploaded.name, uploaded.size) if uploaded else None
    if uploaded and upload_signature != st.session_state.get("_previous_upload"):
        st.session_state["log_input"] = uploaded.getvalue().decode("utf-8", errors="replace")
        st.session_state["_previous_upload"] = upload_signature
    if "log_input" not in st.session_state:
        st.session_state["log_input"] = ""
    log = st.text_area("Paste raw logs", key="log_input", height=260, placeholder="Paste a traceback or application log…")

    mode = st.radio("Analysis method", ["Local rules (always available)", "GroqCloud AI (optional)"], horizontal=True)
    use_groq = mode.startswith("GroqCloud")
    model = st.text_input("Groq model ID", DEFAULT_MODEL, disabled=not use_groq)
    button_label = "Analyze with Groq AI" if use_groq else "Investigate with local rules"
    if st.button(button_label, type="primary"):
        st.session_state.pop("result", None)
        try:
            detected = parse_log(log)
            if use_groq:
                if len(log) > MAX_INPUT_CHARS:
                    st.warning(f"Groq receives at most {MAX_INPUT_CHARS:,} normalized characters. The full log remains in local history.")
                api_key = os.environ.get("GROQ_API_KEY")
                if not api_key:
                    try:
                        api_key = st.secrets.get("GROQ_API_KEY")
                    except Exception:
                        api_key = None
                analysis, usage, source = investigate_with_groq(log, model=model, api_key=api_key)
                result = dict(detected)
                result.update(analysis)
                result["token_usage"] = usage
            else:
                result, source = detected, "rules"
            record_id = save_investigation(log, result, source)
            st.session_state["result"] = (result, source, record_id)
        except (ValueError, RuntimeError) as exc:
            st.error(str(exc))
        except sqlite3.Error as exc:
            st.error(f"Could not use local investigation history: {exc}")

    if "result" in st.session_state:
        result, source, record_id = st.session_state["result"]
        source_label = {"groq": "GroqCloud AI result", "sqlite-cache": "SQLite cache result (no Groq request made)", "rules": "Deterministic rule-based triage"}[source]
        st.success(f"Investigation #{record_id} saved · {source_label}")
        st.markdown(f"### Error Overview\n**{result.get('error_type', result['category'])}** · {result['severity']} · {result['category']}\n\n{result['summary']}")
        if result.get("location"):
            st.caption(f"Location: {result['location']['file']}:{result['location']['line']}")
        if source in ("groq", "sqlite-cache"):
            st.markdown("### Likely Root Cause\n" + result["root_cause"])
            st.markdown("### Explanation\n" + result["explanation"])
            st.markdown("### Practical Fixes")
            for step in result["recommended_fixes"]:
                st.markdown(f"- {step}")
            st.markdown("### Prevention Tip\n" + result["prevention_tip"])
            st.caption(f"Confidence: {result['confidence'].title()} · AI generated; verify against your system.")
            usage = result.get("token_usage", {})
            if usage:
                st.caption(("Token usage from original Groq response: " if source == "sqlite-cache" else "Groq token usage: ") + " · ".join(f"{name.replace('_', ' ')}: {value}" for name, value in usage.items()))
            else:
                st.caption("Groq did not supply token usage values for this response.")
        else:
            st.markdown("### Root Cause\n" + result["root_cause"])
            st.markdown("### Explanation\n" + result["explanation"])
            st.markdown("### Recommended Fix")
            for step in result["recommended_fix"]:
                st.markdown(f"- {step}")
            if result.get("code_or_commands"):
                st.markdown("### Code / Commands")
                st.code(result["code_or_commands"])
            st.markdown("### Prevention Tips")
            for tip in result["prevention"]:
                st.markdown(f"- {tip}")
            st.caption(f"Confidence: {result['confidence']} · {result['uncertainty']}")

elif page == "History":
    st.subheader("Investigation history")
    if not history:
        st.info("History is empty.")
    for row in history:
        with st.expander(f"#{row['id']} · {row['error_type']} · {row['severity']} · {row['created_at']} · {row['source']}"):
            st.code(row["original_log"])
            try:
                st.json(json.loads(row["analysis_json"]))
            except (ValueError, TypeError):
                st.error("This saved analysis is malformed and cannot be displayed.")
            if st.button("Delete this investigation", key=f"delete-{row['id']}"):
                try:
                    delete_investigation(row["id"])
                    st.rerun()
                except sqlite3.Error as exc:
                    st.error(f"Could not delete investigation: {exc}")
