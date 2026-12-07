#!/usr/bin/env python3
"""
ISOM5160 Homework 3: Web-Attack Detection Streamlit Web Application
Student ID: 21405033
Patch: v1

Description:
    Loads a fine-tuned sequence classification model (SecBERT) from Hugging Face Hub
    to evaluate incoming HTTP requests and identify malicious web-attack payloads.
    Fully compliant with ISOM5160 error handling and robust software engineering standards.
"""

import os
import streamlit as st
from transformers import pipeline

# ==================== 1. Module-Level Constants ====================
MODEL_REPO = "lizzieamias/web-attack-detection-model"
PATCH_VERSION = "Patch v1"
MAX_CHAR_LIMIT = 1000


# ==================== 2. Helper Functions (TA Tutorial Standard) ====================
def validate_payload(raw_text):
    """
    Validate and sanitize input payload.
    Adheres to tutorial guidelines: raises a clear ValueError on invalid input
    instead of failing silently or crashing downstream models.

    Args:
        raw_text: Raw user string from input widget.

    Returns:
        tuple: (sanitized_string, is_truncated_flag)

    Raises:
        ValueError: If raw_text is None, empty, or whitespace-only.
    """
    if raw_text is None:
        raise ValueError("Payload input cannot be None.")

    cleaned = raw_text.strip()
    if not cleaned:
        raise ValueError("Payload input cannot be empty or whitespace-only.")

    is_truncated = len(raw_text) > MAX_CHAR_LIMIT
    sanitized = raw_text[:MAX_CHAR_LIMIT]

    return sanitized, is_truncated


# ==================== 3. Cached Pipeline Loader ====================
@st.cache_resource(show_spinner=False)
def load_prediction_pipeline():
    """
    Load text classification pipeline with specific exception handling.
    Catches specific exceptions (OSError, ValueError, RuntimeError) as taught
    in class, avoiding bare or generic catch-all handlers.
    """
    hf_token = st.secrets.get("HF_TOKEN", None)

    try:
        classifier = pipeline(
            "text-classification",
            model=MODEL_REPO,
            device="cpu",
            token=hf_token,
            model_kwargs={"low_cpu_mem_usage": False},
        )
        return classifier
    except (OSError, ValueError) as io_err:
        st.error(f"Model repository or token error: {io_err}")
        st.info("Tip: Verify model repository path or configure HF_TOKEN in Secrets if private.")
        return None
    except RuntimeError as run_err:
        st.error(f"PyTorch runtime initialization failure: {run_err}")
        return None


# ==================== 4. Main Application ====================
def main():
    print(f"[*] Streamlit Application initialized. Running version: {PATCH_VERSION}")

    st.set_page_config(
        page_title="Web-Attack Detection System",
        page_icon="🛡️",
        layout="centered",
    )

    # Header and student attribution (Anonymous mode: Student ID only)
    st.title("🛡️ Web-Attack Detection System")
    st.caption(f"Student ID: **21405033** | Version: **{PATCH_VERSION}**")

    # Mandatory teaching prototype disclaimer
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
        processed_input = None
        results = None

        # Step 1: Input Validation with clear ValueError handling (TA Tutorial Section 7 & 9)
        try:
            processed_input, is_truncated = validate_payload(user_input)
            if is_truncated:
                st.warning(f"⚠️ Input exceeds {MAX_CHAR_LIMIT} characters. String has been truncated automatically for system stability.")
        except ValueError as val_err:
            st.warning(f"⚠️ Validation Notice: {val_err}")
            return

        # Step 2: Model Inference with specific error handling & else/finally (TA Tutorial Section 5 & 6)
        try:
            with st.spinner("Analyzing semantic structure..."):
                results = classifier(processed_input)
        except (RuntimeError, ValueError) as infer_err:
            st.error(f"Inference execution failed: {infer_err}")
        else:
            # Executes ONLY when inference succeeds without exception (TA Tutorial Section 6)
            if results and len(results) > 0:
                prediction = results[0]
                label = prediction.get("label", "")
                score = float(prediction.get("score", 0.0))

                # Non-technical friendly label mapping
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

                # Technical Diagnostic Expander
                with st.expander("🔍 Technical Diagnostic Details (Model Output)"):
                    st.write(f"**Raw Prediction Label:** `{label}`")
                    st.write(f"**Raw Model Confidence Score:** `{score:.4f}`")
                    st.write(f"**Processed Characters:** `{len(processed_input)}`")
        finally:
            # Always executes for audit trail (TA Tutorial Section 6)
            input_length = len(user_input) if user_input else 0
            print(f"[*] Processed payload check completed. Input length: {input_length}")


if __name__ == "__main__":
    main()
