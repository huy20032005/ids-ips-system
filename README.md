# IDS/IPS System

A Machine Learning-based Intrusion Detection and Prevention System for Ubuntu file servers, using XGBoost, network monitoring, and automated response mechanisms.

## Features

- **Data Collection:** Monitors network traffic, SMB activity, file events, CPU/RAM usage, and Samba sessions.
- **Attack Detection:** Uses XGBoost to classify five categories: `BENIGN`, `BRUTE_FORCE`, `RANSOMWARE`, `UDP_FLOOD`, and `SMB_SESSION_FLOOD`.
- **Automated Prevention (IPS):**
  - Blocks malicious IP addresses using `iptables` and terminates Samba sessions.
  - Disables affected SMB accounts, restricts shared-folder access, and attempts file recovery for ransomware attacks.
- **Telegram Notifications:** Sends alerts when suspicious activities are detected.
- **Web Dashboard:** Real-time monitoring, alert history, time filtering, CSV export, and sensor management.
- **Database:** Stores monitoring records, classification results, and security alerts in PostgreSQL.

## Project Structure

```text
ids-ips-system/
├── src/
│   ├── IDS_IPS_System_updated.py
│   ├── XGBoost_Model_trained.py
│   ├── ips_module_v2.py
│   ├── telegram_notifier.py
│   └── config.py
├── training/
│   └── Train_XGBoost_Model.py
├── database/
│   └── ids_database.sql
├── models/
├── data/
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Requirements

- Ubuntu Linux
- Python 3.10+
- PostgreSQL
- Samba
- `iptables` and `libpcap`
- Root/sudo privileges

## Installation

**1. Install system dependencies and Python packages**

```bash
sudo apt update
sudo apt install -y python3-venv postgresql samba iptables libpcap-dev

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**2. Create the database**

```bash
sudo -u postgres createuser --pwprompt your_db_user
sudo -u postgres createdb -O your_db_user your_db_name

psql -h localhost -U your_db_user -d your_db_name -f database/ids_database.sql
```

**3. Configure environment variables**

```bash
cp .env.example .env
chmod 600 .env
nano .env
```

Configure the following variables:

| Variable | Description |
|---|---|
| `DB_NAME`, `DB_USER`, `DB_PASSWORD` | PostgreSQL credentials |
| `DB_HOST`, `DB_PORT` | Database connection settings |
| `SAMBA_SHARE_DIR` | Monitored shared directory |
| `SAMBA_OWNER` | Directory owner (`user:group`) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Telegram notification settings |
| `MODEL_PATH` | Path to the trained model |

Update the network interface (`ens33` by default) and IP whitelist in the source code according to your environment.

## Usage

**Train the XGBoost model**

Place `train_dataset_main.csv` in the `data/` directory. The dataset must contain the required features and a `label` column (0–4) representing all five classes.

```bash
python training/Train_XGBoost_Model.py
```

The trained model is saved to `models/xgboost_trained_main.pkl`.

**Run the IDS/IPS system**

```bash
sudo .venv/bin/python src/IDS_IPS_System_updated.py
```

Access the dashboard at: http://<server-ip>:8050

## Security Notes

- Run the system only in a virtual machine or isolated lab environment. IPS operations modify firewall rules, Samba accounts, and shared-directory permissions.
- The ransomware recovery feature only supports simulated ransomware using `lab_simulation.key`. Failed decryption may result in file deletion. Never use real data.
- The dashboard currently has no authentication. Do not expose port `8050` to the Internet.
- Never load untrusted `.pkl` files.
- Do not commit `.env`, credentials, encryption keys, models, or collected datasets to GitHub.

## Technologies

`Python` · `XGBoost` · `Scapy` · `OpenCV` · `psutil` · `Samba` · `PostgreSQL` · `Dash` · `Plotly` · `Telegram Bot API`