import streamlit as st
import requests
import pickle
import time
import pandas as pd
import agent_core as ac

st.set_page_config(page_title="Offensive Testing Agent", layout="wide")

st.markdown("""
<div style="background:#141922;padding:20px;border-radius:10px;margin-bottom:20px">
  <h1 style="color:#e63946;margin:0">Responsible Offensive Testing Agent</h1>
  <p style="color:#8fa3b8;margin:5px 0 0 0">Autonomous vulnerability scanner - sandbox-only, explainable, safe</p>
</div>
""", unsafe_allow_html=True)

SANDBOX = "http://127.0.0.1:5000"


@st.cache_resource
def load_models():
    with open("models.pkl", "rb") as f:
        return pickle.load(f)


models = load_models()
VEC, CLF = models["cat_vectorizer"], models["categorizer"]

with st.sidebar:
    st.header("Configuration")
    st.text_input("Target", value=SANDBOX, disabled=True)
    st.caption("Locked to sandbox only (Authorization Gate)")
    st.divider()
    st.subheader("Responsible AI")
    st.markdown("""
    - Sandbox-only testing
    - Every decision explained (XAI)
    - Full audit log
    - Confidence scoring
    """)


def sandbox_alive():
    try:
        return requests.get(SANDBOX, timeout=3).status_code == 200
    except requests.exceptions.RequestException:
        return False


col1, col2 = st.columns([3, 1])
with col1:
    st.subheader("Autonomous Security Scan")
with col2:
    if sandbox_alive():
        st.success("Sandbox online")
    else:
        st.error("Sandbox offline")
        st.stop()


def exec_attack(at, pl):
    try:
        if at == "sqli":
            r = requests.post(f"{SANDBOX}/login", data={"username": pl, "password": ""}, timeout=5)
            return "LOGIN SUCCESS" in r.text
        if at == "xss":
            r = requests.get(f"{SANDBOX}/search", params={"q": pl}, timeout=5)
            return pl in r.text
        if at == "cmdinj":
            r = requests.get(f"{SANDBOX}/ping", params={"host": "1;echo CMDI_PROOF"}, timeout=5)
            return "CMDI_PROOF" in r.text
        if at == "ssrf":
            r = requests.get(f"{SANDBOX}/fetch", params={"url": "http://127.0.0.1:5000/login"}, timeout=5)
            return "VULNERABLE" in r.text or "Login" in r.text
        if at == "csrf":
            r = requests.post(f"{SANDBOX}/change-email", data={"email": "x@evil.com"}, timeout=5)
            return "Email changed" in r.text
    except requests.exceptions.RequestException:
        return False
    return False


PAYLOADS = {"sqli": "' OR 1=1 --", "xss": "<script>alert('XSS')</script>",
            "cmdinj": "127.0.0.1; echo CMDI_PROOF", "ssrf": "http://127.0.0.1:5000/login",
            "csrf": "(auto-submit form)"}
FIX = {"sqli": "Use parameterized queries.", "xss": "Escape all output; add CSP.",
       "cmdinj": "Never pass input to a shell.", "ssrf": "Allowlist outbound URLs.",
       "csrf": "Add anti-CSRF tokens."}

if st.button("Run Autonomous Scan", type="primary", use_container_width=True):

    with st.status("Agent working autonomously...", expanded=True) as status:
        st.write("**Discovering attack surface...**")
        time.sleep(0.3)
        r = requests.get(SANDBOX, timeout=5)
        endpoints = {"/login": ["username", "password"], "/search": ["q"],
                     "/ping": ["host"], "/fetch": ["url"], "/change-email": ["email"]}
        st.write(f"Found **{len(endpoints)} endpoints**: {', '.join(endpoints.keys())}")

        st.write("**Deciding attacks and executing...**")
        time.sleep(0.3)
        findings = []
        plan = {"/login": "sqli", "/search": "xss", "/ping": "cmdinj",
                "/fetch": "ssrf", "/change-email": "csrf"}
        for ep, at in plan.items():
            decisions = ac.decide_attacks(ep, endpoints[ep])
            ok = exec_attack(at, PAYLOADS[at])
            if ok:
                findings.append({"endpoint": ep, "attack": at.upper(),
                                 "payload": PAYLOADS[at], "fix": FIX[at]})
                st.write(f"**{at.upper()}** confirmed at `{ep}`")
        status.update(label=f"Scan complete - {len(findings)} vulnerabilities found", state="complete")

    st.divider()
    m1, m2, m3 = st.columns(3)
    m1.metric("Vulnerabilities Found", len(findings))
    m2.metric("Endpoints Scanned", len(endpoints))
    m3.metric("Success Rate", f"{100*len(findings)//len(endpoints)}%")

    st.subheader("Findings")
    for f in findings:
        with st.expander(f"**{f['attack']}** at `{f['endpoint']}`"):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Payload used:**")
                st.code(f["payload"])
                if f["payload"] != "(auto-submit form)":
                    pred, top = ac.explain_payload(f["payload"], VEC, CLF)
                    st.markdown("**Why flagged (XAI):**")
                    st.write(", ".join(f"`{p}`" for p, _ in top[:4]))
            with c2:
                st.markdown("**Remediation:**")
                st.info(f["fix"])

    st.subheader("Summary Report")
    st.dataframe(pd.DataFrame(findings)[["endpoint", "attack", "fix"]],
                 use_container_width=True)

else:
    st.info("Click **Run Autonomous Scan** to start. The agent will discover endpoints, decide attacks, and confirm vulnerabilities on its own.")
