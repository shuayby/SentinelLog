# SentinelLog

## Cybersecurity Log Analysis & Threat Detection System

SentinelLog is a Python-based cybersecurity
monitoring project that analyzes simulated
authentication logs and identifies suspicious
login activity.

## Features

- Authentication log analysis
- Brute-force attack detection
- Potential account compromise detection
- Five-minute brute-force detection window
- Security alert severity classification
- SQLite database storage
- Basic duplicate alert prevention
- Interactive Streamlit dashboard
- Automated brute-force detection tests

## Technologies

- Python
- SQLite
- Streamlit
- Pandas
- Visual Studio Code

## Installation

pip install -r requirements.txt

## Run the Detection System

python3 main.py

## Launch the Dashboard

python3 -m streamlit run dashboard.py

## Run Automated Tests

python3 test_detector.py

## Project Purpose

This project demonstrates practical skills
in cybersecurity monitoring, log analysis,
threat detection, Python automation,
and security data visualization.

## Limitations

This project uses simulated authentication
logs and does not monitor live network traffic.
Detection alerts indicate potential threats,
not confirmed security incidents.
