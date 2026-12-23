import streamlit as st
import pandas as pd
import sqlite3
from detector import read_logs

st.set_page_config(
    page_title="SentinelLog",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SentinelLog")
st.subheader("Cybersecurity Threat Detection Dashboard")

events = pd.DataFrame(read_logs())

with sqlite3.connect("security.db") as conn:
    alerts = pd.read_sql_query(
        "SELECT * FROM alerts", conn
    )

successful = (events["status"] == "SUCCESS").sum()
failed = (events["status"] == "FAILED").sum()

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", len(events))
col2.metric("Successful Logins", int(successful))
col3.metric("Failed Logins", int(failed))
col4.metric("Security Alerts", len(alerts))

st.divider()

st.subheader("Login Activity")
st.bar_chart(events["status"].value_counts())

st.subheader("Failed Attempts by IP")
failed_events = events[events["status"] == "FAILED"]
st.bar_chart(failed_events["ip"].value_counts())

st.subheader("Security Alerts")

severity = st.selectbox(
    "Filter by severity",
    ["ALL", "HIGH", "CRITICAL"]
)

if severity != "ALL":
    alerts = alerts[alerts["severity"] == severity]

st.dataframe(alerts, hide_index=True)

st.subheader("Authentication Logs")
st.dataframe(events, hide_index=True)

st.caption("SentinelLog | Python Cybersecurity Project | Simulated Data")
