# Purpose: Build a single-record Cloud Security IDS application
# that accepts a pasted network dictionary, predicts attacks,
# calculates risk and selects AES-128-GCM or AES-256-GCM.

import ast
import sys
from pathlib import Path

import streamlit as st
from encryption.adaptive_crypto import encrypt_data, decrypt_data
from security.mfa import verify_login
from security.audit_logger import log_event, get_audit_logs

# Configure application
st.set_page_config(
    page_title="Cloud Security IDS",
    page_icon="🛡️",
    layout="wide"
)

# Purpose: Initialize the Streamlit login session state.
if "logged_in_user" not in st.session_state:
    st.session_state["logged_in_user"] = None

# Set project path
PROJECT_ROOT = Path(__file__).resolve().parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.ids_predictor import predict_traffic


# Main heading
st.title("🛡️ Cloud Security and Intrusion Detection System")

st.markdown(
    "Machine learning-based intrusion detection "
    "with risk-based adaptive encryption."
)

# Sidebar navigation
page = st.sidebar.radio(
    "Navigation",
    [
        "Home",
        "Intrusion Detection",
        "Authentication",
        "Adaptive Encryption",
        "Model Performance",
        "Audit Logs"
    ]
)

# Purpose: Require successful password and TOTP verification
# before allowing access to any dashboard page.
if st.session_state["logged_in_user"] is None:

    st.title("Adaptive Cloud Security")
    st.subheader("Multi-Factor Authentication Login")

    with st.form("mfa_login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        otp = st.text_input("Authenticator OTP", max_chars=6)

        login_button = st.form_submit_button("Login")

    # Purpose: Verify MFA credentials and record the login outcome without logging secrets.
    if login_button:
        if verify_login(username, password, otp):
            log_event(
                event_type="LOGIN",
                description="User authenticated successfully",
                status="SUCCESS",
                username=username
            )

            st.session_state["logged_in_user"] = username
            st.success("MFA verification successful!")
            st.rerun()

        else:
            log_event(
                event_type="LOGIN",
                description="Authentication attempt rejected",
                status="FAILURE",
                username=username.strip() or "UNKNOWN"
            )

            st.error("Invalid username, password, or OTP.")

    st.stop()

# Purpose: Show the logged-in user and provide a logout button.
st.sidebar.success(
    f"Logged in: {st.session_state['logged_in_user']}"
)

# Purpose: Record the logout event before clearing the authenticated session.
if st.sidebar.button("Logout"):
    log_event(
        event_type="LOGOUT",
        description="User logged out",
        status="SUCCESS",
        username=st.session_state["logged_in_user"]
    )

    st.session_state["logged_in_user"] = None
    st.rerun()


# HOME PAGE
if page == "Home":

    st.subheader("Welcome to Cloud Security IDS")

    st.info(
        "Enter one network traffic record to detect attacks, "
        "calculate its estimated risk and select encryption."
    )


# INTRUSION DETECTION PAGE
# Purpose: Integrate network prediction, risk-based AES selection,
# actual encryption and authenticated decryption in one workflow.
elif page == "Intrusion Detection":

    st.subheader("Network Traffic Analysis")

    default_record = """{
    'id': 249,
    'dur': 9e-06,
    'proto': 'gre',
    'service': '-',
    'state': 'INT',
    'spkts': 2,
    'dpkts': 0,
    'sbytes': 156,
    'dbytes': 0,
    'rate': 111111.1072,
    'sttl': 254,
    'dttl': 0,
    'sload': 69333328.0,
    'dload': 0.0,
    'sloss': 0,
    'dloss': 0,
    'sinpkt': 0.009,
    'dinpkt': 0.0,
    'sjit': 0.0,
    'djit': 0.0,
    'swin': 0,
    'stcpb': 0,
    'dtcpb': 0,
    'dwin': 0,
    'tcprtt': 0.0,
    'synack': 0.0,
    'ackdat': 0.0,
    'smean': 78,
    'dmean': 0,
    'trans_depth': 0,
    'response_body_len': 0,
    'ct_srv_src': 1,
    'ct_state_ttl': 2,
    'ct_dst_ltm': 1,
    'ct_src_dport_ltm': 1,
    'ct_dst_sport_ltm': 1,
    'ct_dst_src_ltm': 63,
    'is_ftp_login': 0,
    'ct_ftp_cmd': 0,
    'ct_flw_http_mthd': 0,
    'ct_src_ltm': 1,
    'ct_srv_dst': 1,
    'is_sm_ips_ports': 0
}"""

    record_text = st.text_area(
        "Paste complete network record",
        value=default_record,
        height=400
    )

    if st.button("Analyze Network Traffic", use_container_width=True):

        try:
            traffic_record = ast.literal_eval(record_text)

            if not isinstance(traffic_record, dict):
                raise ValueError("Input must be a dictionary.")

            traffic_record.pop("id", None)
            traffic_record.pop("attack_cat", None)
            traffic_record.pop("label", None)

            result = predict_traffic(traffic_record)

            # Purpose: Record the IDS prediction and its risk assessment without storing raw traffic data.
            log_event(
                event_type="IDS_PREDICTION",
                description="Network traffic analysis completed",
                status="SUCCESS",
                username=st.session_state["logged_in_user"],
                details={
                    "predicted_category": result["prediction"],
                    "risk_score": round(result["risk_score"], 4),
                    "normal_probability": round(result["normal_probability"], 4),
                    "selected_encryption": result["encryption"]
                }
            )

            # Store prediction for subsequent encryption interaction
            st.session_state["ids_result"] = result

            # Clear previous encryption output for a new record
            st.session_state.pop("encrypted_package", None)
            st.session_state.pop("encryption_key", None)

        except Exception as error:
            st.error(f"Analysis failed: {error}")
            st.session_state.pop("ids_result", None)

    # Display saved prediction after analysis
    if "ids_result" in st.session_state:

        result = st.session_state["ids_result"]

        st.divider()
        st.subheader("Intrusion Detection Results")

        col1, col2 = st.columns(2)

        col1.metric(
            "Predicted Category",
            result["prediction"]
        )

        col2.metric(
            "Estimated Risk Score",
            f'{result["risk_score"]:.4f}'
        )

        st.write(
            "Normal traffic probability:",
            f'{result["normal_probability"]:.2%}'
        )

        st.progress(
            min(max(result["risk_score"], 0.0), 1.0)
        )

        st.divider()
        st.subheader("Adaptive Encryption Decision")

        algorithm = result["encryption"]

        st.success(f"Selected algorithm: {algorithm}")

        st.write(
            "Risk below 0.70 selects AES-128-GCM. "
            "Risk of 0.70 or above selects AES-256-GCM."
        )

        st.divider()
        st.subheader("Encrypt Sensitive Data")

        plaintext = st.text_area(
            "Enter data to encrypt",
            placeholder="Enter confidential information here..."
        )

        if st.button("Encrypt Data", use_container_width=True):

            if not plaintext.strip():
                st.warning("Please enter data before encryption.")

            else:
                package, key = encrypt_data(
                    plaintext,
                    algorithm
                )

                # Purpose: Record successful encryption without exposing plaintext or encryption keys.
                log_event(
                    event_type="ENCRYPTION",
                    description="Sensitive data encrypted",
                    status="SUCCESS",
                    username=st.session_state["logged_in_user"],
                    details={
                        "algorithm": package["algorithm"]
                    }
                )

                # Keep the secret key in server-side session memory
                st.session_state["encrypted_package"] = package
                st.session_state["encryption_key"] = key

                st.success("Data encrypted successfully!")

        # Display encrypted output
        if "encrypted_package" in st.session_state:

            package = st.session_state["encrypted_package"]

            st.subheader("Encrypted Output")

            st.write("Algorithm:", package["algorithm"])

            st.text_area(
                "Encrypted ciphertext (Base64)",
                value=package["ciphertext"],
                height=120
            )

            st.text_area(
                "Nonce (Base64)",
                value=package["nonce"],
                height=70
            )

            st.caption(
                "The secret key is retained in server-side session memory "
                "for this demonstration and is not displayed."
            )

            if st.button("Verify Decryption"):

                try:
                    recovered_text = decrypt_data(
                        package,
                        st.session_state["encryption_key"]
                    )

                    # Purpose: Record successful authenticated decryption without storing recovered plaintext.
                    log_event(
                        event_type="DECRYPTION",
                        description="Authenticated decryption completed",
                        status="SUCCESS",
                        username=st.session_state["logged_in_user"],
                        details={
                            "algorithm": package["algorithm"]
                        }
                    )

                    st.success("Authenticated decryption successful!")

                    st.text_area(
                        "Recovered original data",
                        value=recovered_text,
                        height=100
                    )

                # Purpose: Record decryption failures without exposing sensitive exception details in the audit log.
                except Exception:
                    log_event(
                        event_type="DECRYPTION",
                        description="Authenticated decryption failed",
                        status="FAILURE",
                        username=st.session_state["logged_in_user"],
                        details={
                            "algorithm": package["algorithm"]
                        }
                    )

                    st.error("Decryption failed. Authentication or integrity verification was unsuccessful.")


# AUTHENTICATION PAGE
# Purpose: Display the current user's authentication status and explain the MFA process.
elif page == "Authentication":

    st.subheader("Multi-Factor Authentication")

    st.success("You are successfully authenticated.")

    st.write(
        "Currently logged-in user:",
        st.session_state["logged_in_user"]
    )

    st.divider()

    st.markdown("### Authentication Methods")

    st.write("**Factor 1: Password Authentication**")
    st.write(
        "The application verifies the user's password using "
        "a salted scrypt password hash."
    )

    st.write("**Factor 2: Time-Based One-Time Password (TOTP)**")
    st.write(
        "After password verification, the application checks "
        "the six-digit OTP generated by the authenticator app."
    )

    st.divider()

    st.markdown("### Authentication Security Features")

    st.write("- Passwords are stored as salted hashes.")
    st.write("- TOTP provides a second authentication factor.")
    st.write("- Invalid login attempts are recorded in the audit database.")
    st.write("- Successful logins and logouts are also recorded.")

    st.info(
        "User registration and authenticator setup are currently "
        "performed through the separate registration utility."
    )


# ADAPTIVE ENCRYPTION PAGE
elif page == "Adaptive Encryption":

    st.subheader("Adaptive Encryption Policy")

    st.write("Risk score below 0.70: AES-128-GCM")
    st.write("Risk score 0.70 or above: AES-256-GCM")

    st.caption(
        "Actual encryption and decryption will be implemented "
        "in the encryption module."
    )


# MODEL PERFORMANCE PAGE
elif page == "Model Performance":

    st.subheader("LightGBM Model Performance")

    col1, col2, col3 = st.columns(3)

    col1.metric("Validation Accuracy", "83.70%")
    col2.metric("Macro F1", "0.6240")
    col3.metric("Weighted F1", "0.8188")

    st.caption(
        "These are validation results, not final test-set results."
    )


# AUDIT LOGS PAGE
# Purpose: Display recent security audit events for the authenticated user.
elif page == "Audit Logs":

    st.subheader("Security Audit Logs")

    st.info(
        "This page displays recorded authentication, "
        "intrusion detection and encryption events."
    )

    logs = get_audit_logs(limit=500)

    if logs:
        import pandas as pd
        import json

        audit_df = pd.DataFrame(logs)

        # Convert the JSON details column into readable text.
        audit_df["details"] = audit_df["details"].apply(
            lambda value: json.dumps(json.loads(value), indent=2)
        )

        st.metric("Total displayed events", len(audit_df))

        st.dataframe(
            audit_df,
            use_container_width=True,
            hide_index=True
        )

        # Allow the authenticated user to export the displayed records.
        csv_data = pd.DataFrame(logs).to_csv(index=False)

        st.download_button(
            label="Download Audit Logs (CSV)",
            data=csv_data,
            file_name="security_audit_logs.csv",
            mime="text/csv"
        )

    else:
        st.warning("No audit events have been recorded yet.")