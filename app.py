#!/usr/bin/env python3
"""
ISOM5160 Homework 3: Web-Attack Detection Streamlit Web Application
Student Name: Chau Wai Tong
Student ID: 21405033
Patch: v1

Description:
    Loads a fine-tuned sequence classification model (SecBERT) from Hugging Face Hub 
    to evaluate incoming HTTP requests and identify malicious web-attack payloads.
"""

import os
import streamlit as st
from transformers import pipeline

# ==================== 1. Module-Level Constants ====================
# This points directly to your uploaded fine-tuned SecBERT model
MODEL_REPO = "lizzieamias/web-attack-detection-model"
PATCH_VERSION = "Patch v1"


# ==================== 2. Cached Pipeline Loader ====================
@st.cache_resource(show_spinner=False)
def load_prediction_pipeline():
    """
    Load the text classification pipeline from Hugging Face Hub.
    Cached across user sessions to minimize latency and CPU/Memory footprint.
    """
    # Retrieve Hugging Face token securely from Streamlit Secrets (for deployment)
    hf_token = st.secrets.get("HF_TOKEN", None)

    try:
        classifier = pipeline(
            "text-classification",
            model=MODEL_REPO,
            device="cpu",  # Forced CPU execution constraint per assignment requirements
            token=hf_token,
            model_kwargs={"low_cpu_mem_usage": False},  # Mandatory flag per assignment instructions
        )
        return classifier
    except Exception as exc:
        st.error(f"Failed to load model from Hugging Face Hub: {exc}")
        st.info("💡 Tip: Verify your repository path or ensure HF_TOKEN is configured in Secrets if private.")
        return None


# ==================== 3. Main Application ====================
def main():
    # Print patch identification to server console on startup (Best Practice Requirement)
    print(f"[*] Streamlit Application initialized. Running version: {PATCH_VERSION}")

    st.set_page_config(
        page_title="Web-Attack Detection System",
        page_icon="🛡️",
        layout="centered",
    )

    # Header and student attribution (Clearly visible in UI)
    st.title("🛡️ Web-Attack Detection System")
    st.caption(f"Student Name: **Chau Wai Tong** | Student ID: **21405033** | Version: **{PATCH_VERSION}**")

    # Mandatory teaching prototype disclaimer (Required to avoid confusing with production controls)
    st.info("⚠️ **Academic Notice:** This application is an academic teaching prototype, not an active production security control.")

    # Load model pipeline
    with st.spinner("Initializing AI Engine from Hugging Face Hub..."):
        classifier = load_prediction_pipeline()

    if classifier is None:
        st.stop()

    st.markdown("---")

    # User Input Interface
    st.subheader("Payload Inspection Panel")
    user_input = st.text_area(
        label="Input an HTTP request string, parameter payload, or log line to evaluate:",
        placeholder="Example: GET /index.html?id=10 OR GET /login.php?user=admin' OR '1'='1 --",
        height=140,
    )

    if st.button("Analyze Payload", type="primary"):
        # 🛡️ Robustness Check 1: Empty or whitespace-only input validation
        if not user_input.strip():
            st.warning("⚠️ Input is empty. Please provide a valid HTTP request or payload to scan.")
            return

        # 🛡️ Robustness Check 2: Length truncation (prevents memory spikes and server crash)
        truncated_input = user_input[:1000]
        if len(user_input) > 1000:
            st.warning("⚠️ Input exceeds 1000 characters. String has been truncated automatically for system stability.")

        try:
            with st.spinner("Analyzing semantic structure..."):
                results = classifier(truncated_input)

            if results and len(results) > 0:
                prediction = results[0]
                label = prediction["label"]
                score = prediction["score"]

                # Non-technical friendly label mapping (Translate label indices to human-readable states)
                is_attack = "1" in label or "LABEL_1" in label or "attack" in label.lower()

                st.markdown("---")
                st.subheader("Analysis Results")

                if is_attack:
                    st.error("🚨 **Threat Detected: Malicious Web Attack Payload**")
                    st.metric(label="Attack Risk Probability", value=f"{score:.2%}")
                    st.markdown("---")
                    st.markdown("**Actionable System Guidance (WAF):**")
                    st.markdown("- **Recommendation:** Block this request immediately.")
                    st.markdown("- **Action:** Flag the client IP address and log this payload for security incident response.")
                else:
                    st.success("✅ **Benign Traffic: Safe Normal Request**")
                    st.metric(label="Safety Confidence", value=f"{score:.2%}")
                    st.markdown("---")
                    st.markdown("**Actionable System Guidance:**")
                    st.markdown("- **Recommendation:** Allow this request to proceed to the application backend.")
                    st.markdown("- **Action:** Log metadata for compliance and audit trail.")

        except Exception as exc:
            st.error(f"Prediction execution error: {exc}")


if __name__ == "__main__":
    main()
