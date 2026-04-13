# 🛡️ CyberShield — Unified Cybersecurity Dashboard

A comprehensive cybersecurity platform integrating **AI-based Intrusion Detection**, **Blockchain Data Integrity**, **Ransomware Detection**, and **Network Security Simulation** into a single interactive dashboard.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Flask](https://img.shields.io/badge/Flask-3.0-green)
![ML](https://img.shields.io/badge/ML-scikit--learn-orange)

---

## 🚀 Features

### 🤖 Module 1: AI Intrusion Detection System (IDS)
- Random Forest classifier trained on NSL-KDD format data
- Real-time traffic classification: Normal, DoS, Probe, R2L, U2R
- Live traffic monitoring with threat visualization
- Model metrics: Precision, Recall, F1-Score, Accuracy

### 🔗 Module 2: Blockchain Data Integrity
- Custom SHA-256 blockchain with proof of work
- File integrity tracking and verification
- Tamper detection with visual chain explorer
- Genesis block, chain validation, and integrity alerts

### 🦠 Module 3: Ransomware Detection Engine
- Shannon entropy analysis for file scanning
- Byte distribution and pattern matching
- Risk scoring: Low, Medium, High, Critical
- Interactive ransomware attack simulation demo

### 🌐 Module 4: Network Security Simulator
- Canvas-based network topology visualization
- 5 attack types: DDoS, Port Scan, MITM, Brute Force, SQL Injection
- Animated packet flow and attack effects
- Configurable firewall rules

---

## 📦 Setup & Installation

### Prerequisites
- Python 3.10 or higher
- pip (Python package manager)

### Installation

```bash
# 1. Navigate to project directory
cd cyber_security

# 2. Create virtual environment
python3 -m venv venv

# 3. Activate virtual environment
source venv/bin/activate     # macOS/Linux
# venv\Scripts\activate      # Windows

# 4. Install dependencies
pip install -r requirements.txt

# 5. Run the application
python app.py
```

### Access
Open your browser and navigate to: **http://localhost:5000**

---

## 🏗️ Project Structure

```
cyber_security/
├── app.py                    # Flask entry point
├── requirements.txt          # Dependencies
├── README.md                 # Documentation
│
├── backend/
│   ├── config.py             # Configuration
│   ├── models/
│   │   ├── intrusion_detector.py   # IDS ML model
│   │   ├── blockchain.py           # Blockchain engine
│   │   ├── ransomware_detector.py  # Ransomware analyzer
│   │   └── network_simulator.py    # Network simulator
│   ├── routes/
│   │   ├── intrusion_routes.py     # IDS API
│   │   ├── blockchain_routes.py    # Blockchain API
│   │   ├── ransomware_routes.py    # Ransomware API
│   │   └── network_routes.py       # Network API
│   └── data/
│       ├── sample_traffic.csv      # Training data
│       └── sample_files/           # Demo files
│
├── frontend/
│   ├── index.html            # Dashboard UI
│   ├── css/styles.css        # Design system
│   └── js/
│       ├── app.js            # Main controller
│       ├── intrusion.js      # IDS module
│       ├── blockchain.js     # Blockchain module
│       ├── ransomware.js     # Ransomware module
│       └── network.js        # Network module
│
└── trained_models/           # Saved ML models
```

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Backend | Python 3.10+ / Flask |
| AI/ML | scikit-learn (Random Forest) |
| Blockchain | Custom Python (SHA-256) |
| Frontend | HTML5, CSS3, JavaScript |
| Charts | Chart.js |

---

## 📡 API Endpoints

| Module | Endpoint | Method | Description |
|--------|----------|--------|-------------|
| IDS | `/api/ids/train` | POST | Train the model |
| IDS | `/api/ids/predict` | POST | Classify traffic |
| IDS | `/api/ids/live` | GET | Live traffic feed |
| Blockchain | `/api/blockchain/add` | POST | Add file to chain |
| Blockchain | `/api/blockchain/verify` | POST | Verify integrity |
| Blockchain | `/api/blockchain/validate` | GET | Validate chain |
| Ransomware | `/api/ransomware/scan` | POST | Scan file |
| Ransomware | `/api/ransomware/demo` | GET | Attack simulation |
| Network | `/api/network/topology` | GET | Get topology |
| Network | `/api/network/attack` | POST | Launch attack |

---

## 👨‍💻 Author

CyberShield — Built as a comprehensive cybersecurity demonstration project.
