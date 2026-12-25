import streamlit as st
import pandas as pd
import joblib
import plotly.express as px
import os

st.set_page_config(
    page_title="Network Intrusion Detection",
    page_icon="🛡️",
    layout="wide"
)

# Load trained model
@st.cache_resource
def load_model():
    return joblib.load("best_intrusion_model.pkl")

model = load_model()

st.title("🛡️ Network Intrusion Detection System")
st.markdown("### Machine Learning Based Attack Classification")

st.sidebar.title("Navigation")
page = st.sidebar.radio(
    "Select Page",
    ["Dashboard", "Attack Detection", "About Project"]
)

if page == "Dashboard":

    st.subheader("Security Dashboard")

    col1, col2, col3 = st.columns(3)

    col1.metric("ML Algorithm", "Decision Tree")
    col2.metric("Dataset", "NSL-KDD")
    col3.metric("Model Status", "Active 🟢")

    st.info("Upload network traffic data to identify suspicious activity.")

elif page == "Attack Detection":

    st.subheader("Network Traffic Analysis")

    uploaded_file = st.file_uploader(
        "Upload KDD network traffic CSV/TXT file",
        type=["csv", "txt"]
    )

    columns = [
        'duration','protocol_type','service','flag','src_bytes',
        'dst_bytes','land','wrong_fragment','urgent','hot',
        'num_failed_logins','logged_in','num_compromised',
        'root_shell','su_attempted','num_root','num_file_creations',
        'num_shells','num_access_files','num_outbound_cmds',
        'is_host_login','is_guest_login','count','srv_count',
        'serror_rate','srv_serror_rate','rerror_rate',
        'srv_rerror_rate','same_srv_rate','diff_srv_rate',
        'srv_diff_host_rate','dst_host_count','dst_host_srv_count',
        'dst_host_same_srv_rate','dst_host_diff_srv_rate',
        'dst_host_same_src_port_rate','dst_host_srv_diff_host_rate',
        'dst_host_serror_rate','dst_host_srv_serror_rate',
        'dst_host_rerror_rate','dst_host_srv_rerror_rate',
        'label','difficulty'
    ]

    if uploaded_file is not None:

        try:
            data = pd.read_csv(uploaded_file, header=None)

            if data.shape[1] == 43:
                data.columns = columns
                data = data.drop(
                    columns=['label', 'difficulty']
                )

            elif data.shape[1] == 41:
                data.columns = columns[:41]

            else:
                st.error("Invalid dataset format. Expected 41 or 43 columns.")
                st.stop()

            predictions = model.predict(data)

            results = pd.DataFrame({
                "Predicted Attack": predictions
            })

            results["Status"] = results["Predicted Attack"].apply(
                lambda x: "Normal" if x == "normal" else "Attack"
            )

            st.success("Network traffic analysis completed!")

            total = len(results)
            attacks = (results["Status"] == "Attack").sum()
            normal = (results["Status"] == "Normal").sum()

            c1, c2, c3 = st.columns(3)

            c1.metric("Total Records", total)
            c2.metric("Normal Traffic", normal)
            c3.metric("Detected Attacks", attacks)

            st.subheader("Classification Results")
            st.dataframe(results, use_container_width=True)

            chart = results["Status"].value_counts().reset_index()
            chart.columns = ["Traffic Type", "Count"]

            fig = px.pie(
                chart,
                names="Traffic Type",
                values="Count",
                title="Network Traffic Classification"
            )

            st.plotly_chart(fig, use_container_width=True)

            csv = results.to_csv(index=False)

            st.download_button(
                "Download Detection Results",
                csv,
                "intrusion_results.csv",
                "text/csv"
            )

        except Exception as e:
            st.error(f"Error processing dataset: {e}")

elif page == "About Project":

    st.subheader("About Our Project")

    st.write("""
    Project Title:
    Network Intrusion Detection and 
Attack  Classification
    Using Machine Learning.

    Machine Learning Algorithm:Decision Tree Classifier.

    Dataset:
    NSL-KDD Dataset.

    Objective:
    To identify normal and malicious network traffic
    and classify different types of cyber attacks.
    """)
    st.divider()
    st.subheader("Developer")

    st.write("Developed by: Vinay Angadi")
    st.write("USN: 2HB24IS025")
    st.write("Branch: Information Science and Engineering")
    

    st.caption("VTU Mini Project | 2026")

    st.write("Developed as a VTU Mini Project.")