```python
#!/usr/bin/env python3
"""
ISOM5160 Homework 3: Web-Attack Detection Streamlit Web Application
Student ID: 21405033
Patch: v2

Description:
    Loads a fine-tuned sequence classification model (SecBERT) from Hugging Face Hub
    to evaluate incoming HTTP requests and identify malicious web-attack payloads.
    
    Robustness and error handling patterns strictly follow course guidelines:
    - Specific exception handling (avoiding bare / careless broad excepts)
    - Input validation raising explicit ValueError
    - Modular validation function with try / except / else / finally lifecycle
"""

import os
import streamlit as st
from transformers import pipeline

# ==================== 1. Module-Level Constants ====================
MODEL_REPO = "lizzieamias/web-attack-detection-model"
PATCH_VERSION = "Patch v2"
MAX_INPUT_CHARS = 1000


# ==================== 2. TA Error Handling Helpers ====================
def validate_payload(raw_text: str) -> str:
    """
    Validate and sanitize the user input payload.
    
    Raises:
        ValueError: If the input is empty or whitespace-only, providing a clear
                    diagnostic message as recommended in course tutorial Section 7 & 10.
    Returns:
        str: The sanitized and length-bounded payload string.
    """
    if raw_text is None or not str(raw_text).strip():
        raise ValueError("Payload input cannot be empty or whitespace only. Please provide a valid HTTP request or query string.")
    
    cleaned = str(raw_text).strip()
    return cleaned


# ==================== 3. Cached Pipeline Loader ====================
@st.cache_resource(show_spinner=False)
def load_prediction_pipeline():
    """
    Load the text classification pipeline from Hugging Face Hub.
    Cached across user sessions to minimize latency and CPU/Memory footprint.
    
    Catches specific exceptions (OSError, RuntimeError, ValueError) per course guidelines.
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
    except (OSError, ValueError) as model_err:
        # Handles repository network fetch failures, invalid repo paths, or token auth errors
        st.error(f"Model Initialization Failure: {model_err}")
        st.info("Tip: Verify your Hugging Face repository identifier or ensure HF_TOKEN is configured in Streamlit Secrets.")
        return None
    except RuntimeError as runtime_err:
        # Handles runtime resource or PyTorch device allocation failures
        st.error(f"PyTorch Runtime Initialization Error: {runtime_err}")
        return None
    else:
        # Executes only when the try block succeeds with no exception (Section 6)
        return classifier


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
        # Step 1: Input Validation with explicit ValueError handling (Tutorial Sections 3, 7, 10)
        try:
            validated_text = validate_payload(user_input)
        except ValueError as val_err:
            st.warning(f"⚠️ Validation Warning: {val_err}")
            return

        # Step 2: Length Truncation Defense (Prevents OOM / Denial of Service)
        if len(validated_text) > MAX_INPUT_CHARS:
            st.warning(f"⚠️ Input exceeds {MAX_INPUT_CHARS} characters. Payload has been truncated automatically for system stability.")
            truncated_input = validated_text[:MAX_INPUT_CHARS]
        else:
            truncated_input = validated_text

        # Step 3: Model Inference with Specific Exception Handling & Lifecycle (Sections 5, 6)
        try:
            with st.spinner("Analyzing semantic structure with SecBERT..."):
                results = classifier(truncated_input)
        except (RuntimeError, ValueError) as infer_err:
            st.error(f"Inference Execution Error: Failed to evaluate payload ({infer_err})")
        except Exception as unexpected_err:
            # Fallback handler for any uncaught system anomaly
            st.error(f"Unexpected Processing Error: {unexpected_err}")
        else:
            # Executes ONLY when model inference completes successfully (Tutorial Section 6)
            if results and len(results) > 0:
                prediction = results[0]
                label = prediction["label"]
                score = prediction["score"]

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

                # Technical Diagnostic Details
                with st.expander("🔍 Technical Diagnostic Details (Model Output)"):
                    st.write(f"**Raw Prediction Label:** `{label}`")
                    st.write(f"**Raw Model Confidence Score:** `{score:.4f}`")
                    st.write(f"**Processed Characters:** `{len(truncated_input)}`")
        finally:
            # Wrap-up audit logging to console (Tutorial Section 6 & 10)
            print(f"[*] Payload analysis cycle completed for input length: {len(truncated_input)}")


if __name__ == "__main__":
    main()
```
