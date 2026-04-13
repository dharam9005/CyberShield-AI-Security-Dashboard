"""
CyberShield Configuration
"""
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

class Config:
    """Application configuration."""
    SECRET_KEY = os.environ.get('SECRET_KEY', 'cybershield-secret-key-2024')
    DEBUG = True
    
    # Paths
    DATA_DIR = os.path.join(BASE_DIR, 'backend', 'data')
    MODEL_DIR = os.path.join(BASE_DIR, 'trained_models')
    SAMPLE_FILES_DIR = os.path.join(DATA_DIR, 'sample_files')
    FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend')
    
    # ML Settings
    IDS_MODEL_PATH = os.path.join(MODEL_DIR, 'ids_model.joblib')
    IDS_SCALER_PATH = os.path.join(MODEL_DIR, 'ids_scaler.joblib')
    
    # Blockchain Settings
    BLOCKCHAIN_DIFFICULTY = 2  # Number of leading zeros in hash
    
    # Network Simulator Settings
    MAX_SIMULATION_NODES = 20
    PACKET_HISTORY_SIZE = 100
