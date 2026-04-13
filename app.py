"""
CyberShield - Unified Cybersecurity Dashboard
Main Flask application entry point.

Integrates:
- AI-Based Intrusion Detection System (IDS)
- Blockchain-Based Data Integrity Verification
- Ransomware Detection Engine
- Network Security Simulator
"""

import os
from flask import Flask, send_from_directory, jsonify
from flask_cors import CORS

from backend.config import Config
from backend.models.intrusion_detector import IntrusionDetector
from backend.models.blockchain import Blockchain
from backend.models.ransomware_detector import RansomwareDetector
from backend.models.network_simulator import NetworkSimulator

from backend.routes.intrusion_routes import ids_bp, init_detector
from backend.routes.blockchain_routes import blockchain_bp, init_blockchain
from backend.routes.ransomware_routes import ransomware_bp, init_detector as init_ransomware
from backend.routes.network_routes import network_bp, init_simulator


def create_app():
    """Create and configure the Flask application."""
    app = Flask(__name__, static_folder='frontend', static_url_path='')
    app.config.from_object(Config)
    
    # Enable CORS
    CORS(app)
    
    # Ensure directories exist
    os.makedirs(Config.MODEL_DIR, exist_ok=True)
    os.makedirs(Config.DATA_DIR, exist_ok=True)
    
    # Initialize modules
    # 1. Intrusion Detection System
    ids = IntrusionDetector(
        model_path=Config.IDS_MODEL_PATH,
        scaler_path=Config.IDS_SCALER_PATH
    )
    init_detector(ids)
    
    # Auto-train if model doesn't exist
    data_path = os.path.join(Config.DATA_DIR, 'sample_traffic.csv')
    if not os.path.exists(Config.IDS_MODEL_PATH) and os.path.exists(data_path):
        print("🤖 Training IDS model on sample data...")
        metrics = ids.train(data_path)
        print(f"✅ IDS Model trained! Accuracy: {metrics['accuracy']}%")
    
    # 2. Blockchain
    bc = Blockchain(difficulty=Config.BLOCKCHAIN_DIFFICULTY)
    init_blockchain(bc)
    print("🔗 Blockchain initialized with genesis block")
    
    # 3. Ransomware Detector
    ransomware = RansomwareDetector()
    init_ransomware(ransomware)
    print("🦠 Ransomware detector initialized")
    
    # 4. Network Simulator
    network = NetworkSimulator()
    init_simulator(network)
    print("🌐 Network simulator initialized with default topology")
    
    # Register blueprints
    app.register_blueprint(ids_bp)
    app.register_blueprint(blockchain_bp)
    app.register_blueprint(ransomware_bp)
    app.register_blueprint(network_bp)
    
    # Serve frontend
    @app.route('/')
    def index():
        return send_from_directory('frontend', 'index.html')
    
    @app.route('/health')
    def health():
        return jsonify({
            'status': 'running',
            'modules': {
                'ids': 'active',
                'blockchain': 'active',
                'ransomware': 'active',
                'network': 'active'
            }
        })
    
    print("\n" + "=" * 60)
    print("🛡️  CyberShield - Unified Cybersecurity Dashboard")
    print("=" * 60)
    print("   Modules loaded:")
    print("   • AI Intrusion Detection System (IDS)")
    print("   • Blockchain Data Integrity")
    print("   • Ransomware Detection Engine")
    print("   • Network Security Simulator")
    print("=" * 60 + "\n")
    
    return app


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, host='0.0.0.0', port=5001)
