import streamlit as st

from analyzer.static_fetch import fetch_website
from analyzer.features import (
    analyze_ssl,
    analyze_login_forms,
    analyze_visual_quality,
    analyze_site_legitimacy
)
from analyzer.dynamic_fetch import capture_screenshot
from analyzer.scorer import calculate_risk


# =========================================================
# GLOBAL THEME & ANIMATIONS
# =========================================================
st.markdown("""
<style>
.stApp {
    background: radial-gradient(circle at top left, #2b0f3f, #0b0214 70%);
    color: #f5f5f5;
    font-family: 'Inter', sans-serif;
}
h1, h2, h3 {
    background: linear-gradient(90deg, #a855f7, #ef4444);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}
input {
    border-radius: 12px !important;
    border: 1px solid #7c3aed !important;
    background-color: #12091f !important;
    color: white !important;
}
button {
    background: linear-gradient(135deg, #7c3aed, #ef4444) !important;
    border-radius: 14px !important;
    color: white !important;
    font-weight: 600 !important;
}
.card {
    background: rgba(255,255,255,0.06);
    border-radius: 18px;
    padding: 1.2rem;
    margin-bottom: 1.2rem;
    backdrop-filter: blur(14px);
    border: 1px solid rgba(255,255,255,0.08);
}
.success { border-left: 6px solid #22c55e; }
.warning { border-left: 6px solid #f59e0b; }
.error   { border-left: 6px solid #ef4444; }
</style>
""", unsafe_allow_html=True)


# =========================================================
# PAGE CONFIG
# =========================================================
st.set_page_config(
    page_title="Phishing Website Detector",
    layout="centered"
)


# =========================================================
# HERO
# =========================================================
st.markdown("""
<div class="card">
    <h1>Phishing Website Detector</h1>
    <p>
        Hybrid detection using
        <b>live website analysis</b>,
        <b>computer vision</b>, and
        <b>explainable risk scoring</b>.
    </p>
</div>
""", unsafe_allow_html=True)


# =========================================================
# INPUT
# =========================================================
url = st.text_input(
    "Enter website URL",
    placeholder="https://example.com"
)


# =========================================================
# MAIN PIPELINE
# =========================================================
if st.button("Analyze Website"):

    if not url:
        st.warning("Please enter a valid URL.")
        st.stop()

    with st.spinner("🧠 Analyzing website security, structure, and visuals..."):
        result = fetch_website(url)

    if not result.get("success"):
        st.markdown("<div class='card error'>", unsafe_allow_html=True)
        st.subheader("Website Status")
        st.error("❌ Website could not be reached (DNS / connection failure).")
        st.markdown("</div>", unsafe_allow_html=True)
        st.stop()

    # =====================================================
    # LEGITIMACY CHECK (IMPORTANT FIX)
    # =====================================================
    legitimacy = analyze_site_legitimacy(
       result.get("html", ""),
       result.get("status_code", 0),
       result.get("final_url", "")
    )


    if not legitimacy["legitimate"]:
        st.markdown("<div class='card error'>", unsafe_allow_html=True)
        st.subheader("Website Status")
        st.error(f"❌ {legitimacy['reason']}")
        st.markdown("</div>", unsafe_allow_html=True)
        st.stop()

    # =====================================================
    # BASIC INFO
    # =====================================================
    st.markdown("<div class='card'>", unsafe_allow_html=True)
    st.subheader("Basic Website Information")
    st.write(f"**Final URL:** {result['final_url']}")
    st.write(f"**Domain:** {result['domain']}")
    st.write(f"**HTTPS Enabled:** {result['https']}")
    st.write(f"**Status Code:** {result['status_code']}")
    st.write(f"**Redirect Count:** {result['redirect_count']}")
    st.markdown("</div>", unsafe_allow_html=True)


    # =====================================================
    # SSL ANALYSIS
    # =====================================================
    st.markdown("<div class='card'>", unsafe_allow_html=True)
    st.subheader("SSL Certificate Analysis")

    ssl_result = analyze_ssl(result["domain"])

    if not ssl_result.get("ssl_available"):
        st.error("SSL certificate missing or invalid.")
    else:
        st.write(f"**Issuer:** {ssl_result['issuer']}")
        st.write(f"**Expired:** {ssl_result['expired']}")
    st.markdown("</div>", unsafe_allow_html=True)


    # =====================================================
    # LOGIN FORM ANALYSIS
    # =====================================================
    st.markdown("<div class='card'>", unsafe_allow_html=True)
    st.subheader("Login & Credential Analysis")

    form_result = analyze_login_forms(
        result["html"],
        result["final_url"]
    )

    st.write(f"**Password Forms:** {form_result['password_form_count']}")
    st.write(f"**External Credential Submission:** {form_result['external_submission']}")

    if form_result["external_submission"]:
        st.error("Credentials submitted to an external domain.")
    st.markdown("</div>", unsafe_allow_html=True)


    # =====================================================
    # SCREENSHOT + CV
    # =====================================================
    st.markdown("<div class='card'>", unsafe_allow_html=True)
    st.subheader("Visual Website Snapshot")

    with st.spinner("🧠 Capturing screenshot for visual analysis..."):
        screenshot_result = capture_screenshot(
           result["final_url"],
           output_path="screenshots/site.png"
    )

    visual_result = None

    if screenshot_result.get("success"):
        st.image(
            screenshot_result["screenshot_path"],
            use_column_width=True
        )

        st.subheader("Computer Vision Analysis")

        visual_result = analyze_visual_quality(
            screenshot_result["screenshot_path"]
        )

        st.write(f"**Blurry Page:** {visual_result['blurry']}")
        st.write(f"**Low Contrast:** {visual_result['low_contrast']}")
        st.write(f"**Mostly Empty Layout:** {visual_result['mostly_empty']}")
    else:
        st.warning("Screenshot unavailable.")

    st.markdown("</div>", unsafe_allow_html=True)



    # =====================================================
    # FINAL RISK ASSESSMENT
    # =====================================================
    risk = calculate_risk(
        static_result=result,
        ssl_result=ssl_result,
        form_result=form_result,
        visual_result=visual_result
    )

    st.markdown("<div class='card'>", unsafe_allow_html=True)
    st.subheader("Final Risk Assessment")
    st.write(f"**Risk Score:** {risk['score']} / 100")

    if risk["verdict"] == "PHISHING":
        st.markdown("<div class='card error'><h2>🚨 PHISHING WEBSITE</h2></div>", unsafe_allow_html=True)
    elif risk["verdict"] == "SUSPICIOUS":
        st.markdown("<div class='card warning'><h2>⚠️ SUSPICIOUS WEBSITE</h2></div>", unsafe_allow_html=True)
    else:
        st.markdown("<div class='card success'><h2>✅ LEGITIMATE WEBSITE</h2></div>", unsafe_allow_html=True)

    st.subheader("Reasoning")
    for r in risk["reasons"]:
        st.write(f"- {r}")

    st.markdown("</div>", unsafe_allow_html=True)
