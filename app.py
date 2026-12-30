import streamlit as st
import pandas as pd
import joblib
import plotly.express as px

st.set_page_config(
    page_title="Network Intrusion Detection",
    page_icon="🛡️",
    layout="wide"
)

@st.cache_resource
def load_model():
    return joblib.load("best_intrusion_model.pkl")

model = load_model()

columns = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]

st.title("🛡️ Network Intrusion Detection System")
st.caption("Machine Learning Based Attack Classification")

st.sidebar.title("Navigation")
page = st.sidebar.radio(
    "Select Page",
    ["Dashboard", "Attack Detection", "About Project"]
)

if page == "Dashboard":

    st.title("Project Dashboard")

    st.write(
        "This system detects suspicious network traffic "
        "using a Decision Tree Machine Learning model."
    )

    col1, col2 = st.columns(2)

    col1.metric("ML Algorithm", "Decision Tree")
    col2.metric("Dataset", "NSL-KDD")

    st.info("Go to Attack Detection to upload network traffic data.")

elif page == "Attack Detection":

    st.title("Network Attack Detection")

    st.write("Upload an NSL-KDD CSV or TXT dataset.")

    uploaded_file = st.file_uploader(
        "Upload Dataset",
        type=["csv", "txt"]
    )

    if uploaded_file is not None:

        try:
            data = pd.read_csv(
                uploaded_file,
                header=None,
                sep=","
            )

            if data.shape[1] == 43:
                data = data.iloc[:, :41]

            elif data.shape[1] != 41:
                st.error("Please upload a valid NSL-KDD dataset.")
                st.stop()

            data.columns = columns

            predictions = model.predict(data)

            results = pd.DataFrame({
                "Prediction": predictions
            })

            results["Status"] = results["Prediction"].apply(
                lambda x: "Normal" if str(x).lower() == "normal"
                else "Attack"
            )

            normal = (results["Status"] == "Normal").sum()
            attacks = (results["Status"] == "Attack").sum()

            st.success("Analysis completed!")

            col1, col2 = st.columns(2)

            col1.metric("Normal Traffic", normal)
            col2.metric("Detected Attacks", attacks)

            chart_data = pd.DataFrame({
                "Category": ["Normal", "Attack"],
                "Count": [normal, attacks]
            })

            fig = px.pie(
                chart_data,
                names="Category",
                values="Count",
                title="Network Traffic Analysis"
            )

            st.plotly_chart(fig, use_container_width=True)

            st.subheader("Prediction Results")

            st.dataframe(
                results,
                use_container_width=True
            )

            csv = results.to_csv(index=False).encode("utf-8")

            st.download_button(
                "Download Results",
                csv,
                "intrusion_results.csv",
                "text/csv"
            )

        except Exception as e:
            st.error(f"Error processing dataset: {e}")

elif page == "About Project":

    st.title("About Our Project")

    st.write("""
    Network Intrusion Detection and Attack Classification
    Using Machine Learning.

    Algorithm: Decision Tree
    Dataset: NSL-KDD
    """)

    st.subheader("Developer")

    st.write("Vinay Angadi - 2HB24IS025")
    
    st.caption("VTU Mini Project | 2026")
   
