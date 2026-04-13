"""
AI-Based Intrusion Detection System (IDS)
Uses Random Forest classifier on network traffic features to detect intrusions.
Supports 5 classes: normal, dos, probe, r2l, u2r
"""

import os
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib
import random
import time


class IntrusionDetector:
    """ML-based network intrusion detection system."""
    
    # Feature columns used for training/prediction
    FEATURE_COLUMNS = [
        'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
        'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
        'num_compromised', 'root_shell', 'su_attempted', 'num_root',
        'num_file_creations', 'num_shells', 'num_access_files', 'is_guest_login',
        'count', 'srv_count', 'serror_rate', 'srv_serror_rate', 'rerror_rate',
        'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate', 'srv_diff_host_rate',
        'dst_host_count', 'dst_host_srv_count', 'dst_host_same_srv_rate',
        'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
        'dst_host_srv_diff_host_rate', 'dst_host_serror_rate',
        'dst_host_srv_serror_rate', 'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
    ]
    
    ATTACK_CATEGORIES = ['normal', 'dos', 'probe', 'r2l', 'u2r']
    
    ATTACK_DESCRIPTIONS = {
        'normal': 'Normal traffic - No threat detected',
        'dos': 'Denial of Service - Flooding attack attempting to overwhelm resources',
        'probe': 'Probing Attack - Surveillance and scanning for vulnerabilities',
        'r2l': 'Remote to Local - Unauthorized remote access attempt',
        'u2r': 'User to Root - Privilege escalation attempt'
    }
    
    SEVERITY_MAP = {
        'normal': 0,
        'dos': 3,
        'probe': 2,
        'r2l': 4,
        'u2r': 5
    }
    
    def __init__(self, model_path=None, scaler_path=None):
        """Initialize the intrusion detector."""
        self.model = None
        self.scaler = StandardScaler()
        self.model_path = model_path
        self.scaler_path = scaler_path
        self.is_trained = False
        self.metrics = {}
        self.detection_log = []
        
        # Try to load existing model
        if model_path and os.path.exists(model_path):
            self.load_model()
    
    def train(self, data_path):
        """Train the IDS model on CSV data."""
        # Load data
        df = pd.read_csv(data_path)
        
        X = df[self.FEATURE_COLUMNS].values
        y = df['label'].values
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.3, random_state=42, stratify=y
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Train Random Forest
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X_train_scaled, y_train)
        
        # Evaluate
        y_pred = self.model.predict(X_test_scaled)
        accuracy = accuracy_score(y_test, y_pred)
        report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
        
        self.metrics = {
            'accuracy': round(accuracy * 100, 2),
            'precision': round(report.get('weighted avg', {}).get('precision', 0) * 100, 2),
            'recall': round(report.get('weighted avg', {}).get('recall', 0) * 100, 2),
            'f1_score': round(report.get('weighted avg', {}).get('f1-score', 0) * 100, 2),
            'samples_trained': len(X_train),
            'samples_tested': len(X_test),
            'classes': list(self.model.classes_)
        }
        
        self.is_trained = True
        
        # Save model
        if self.model_path:
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            joblib.dump(self.model, self.model_path)
            if self.scaler_path:
                joblib.dump(self.scaler, self.scaler_path)
        
        return self.metrics
    
    def predict(self, features):
        """Predict traffic classification.
        
        Args:
            features: dict or list of feature values
            
        Returns:
            dict with prediction, confidence, severity, and description
        """
        if not self.is_trained and not self.model:
            return self._simulated_predict(features)
        
        if isinstance(features, dict):
            feature_values = [features.get(col, 0) for col in self.FEATURE_COLUMNS]
        else:
            feature_values = features
        
        X = np.array(feature_values).reshape(1, -1)
        X_scaled = self.scaler.transform(X)
        
        prediction = self.model.predict(X_scaled)[0]
        probabilities = self.model.predict_proba(X_scaled)[0]
        confidence = round(float(max(probabilities)) * 100, 2)
        
        result = {
            'prediction': prediction,
            'confidence': confidence,
            'severity': self.SEVERITY_MAP.get(prediction, 0),
            'description': self.ATTACK_DESCRIPTIONS.get(prediction, 'Unknown'),
            'probabilities': {cls: round(float(prob) * 100, 2) 
                            for cls, prob in zip(self.model.classes_, probabilities)},
            'timestamp': time.time()
        }
        
        self.detection_log.append(result)
        if len(self.detection_log) > 1000:
            self.detection_log = self.detection_log[-500:]
        
        return result
    
    def _simulated_predict(self, features):
        """Provide simulated predictions when no model is trained."""
        categories = self.ATTACK_CATEGORIES
        weights = [0.5, 0.2, 0.15, 0.1, 0.05]
        prediction = random.choices(categories, weights=weights, k=1)[0]
        confidence = round(random.uniform(75, 99), 2)
        
        result = {
            'prediction': prediction,
            'confidence': confidence,
            'severity': self.SEVERITY_MAP.get(prediction, 0),
            'description': self.ATTACK_DESCRIPTIONS.get(prediction, 'Unknown'),
            'probabilities': {cat: round(random.uniform(1, 95), 2) for cat in categories},
            'timestamp': time.time(),
            'simulated': True
        }
        result['probabilities'][prediction] = confidence
        
        self.detection_log.append(result)
        return result
    
    def generate_live_traffic(self):
        """Generate simulated live network traffic for demo."""
        protocols = ['TCP', 'UDP', 'ICMP']
        services = ['HTTP', 'HTTPS', 'SSH', 'FTP', 'DNS', 'SMTP', 'TELNET']
        
        traffic = {
            'duration': random.randint(0, 60),
            'protocol_type': random.choice([1, 2, 3]),
            'service': random.randint(1, 70),
            'flag': random.randint(1, 11),
            'src_bytes': random.randint(0, 50000),
            'dst_bytes': random.randint(0, 50000),
            'land': random.choice([0, 0, 0, 0, 1]),
            'wrong_fragment': random.choice([0, 0, 0, 1]),
            'urgent': 0,
            'hot': random.randint(0, 5),
            'num_failed_logins': random.choice([0, 0, 0, 0, 1]),
            'logged_in': random.choice([0, 1]),
            'num_compromised': random.choice([0, 0, 0, 1]),
            'root_shell': random.choice([0, 0, 0, 0, 1]),
            'su_attempted': 0,
            'num_root': random.choice([0, 0, 0, 1]),
            'num_file_creations': random.choice([0, 0, 0, 1]),
            'num_shells': 0,
            'num_access_files': 0,
            'is_guest_login': 0,
            'count': random.randint(1, 511),
            'srv_count': random.randint(1, 511),
            'serror_rate': round(random.uniform(0, 1), 2),
            'srv_serror_rate': round(random.uniform(0, 1), 2),
            'rerror_rate': round(random.uniform(0, 1), 2),
            'srv_rerror_rate': round(random.uniform(0, 1), 2),
            'same_srv_rate': round(random.uniform(0, 1), 2),
            'diff_srv_rate': round(random.uniform(0, 1), 2),
            'srv_diff_host_rate': round(random.uniform(0, 1), 2),
            'dst_host_count': random.randint(0, 255),
            'dst_host_srv_count': random.randint(0, 255),
            'dst_host_same_srv_rate': round(random.uniform(0, 1), 2),
            'dst_host_diff_srv_rate': round(random.uniform(0, 0.1), 2),
            'dst_host_same_src_port_rate': round(random.uniform(0, 1), 2),
            'dst_host_srv_diff_host_rate': round(random.uniform(0, 0.1), 2),
            'dst_host_serror_rate': round(random.uniform(0, 1), 2),
            'dst_host_srv_serror_rate': round(random.uniform(0, 1), 2),
            'dst_host_rerror_rate': round(random.uniform(0, 1), 2),
            'dst_host_srv_rerror_rate': round(random.uniform(0, 1), 2),
        }
        
        prediction = self.predict(list(traffic.values()))
        
        # Add display-friendly metadata
        src_ip = f"192.168.{random.randint(1,10)}.{random.randint(1,254)}"
        dst_ip = f"10.0.{random.randint(1,5)}.{random.randint(1,254)}"
        
        return {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': random.choice(protocols),
            'service': random.choice(services),
            'src_bytes': traffic['src_bytes'],
            'dst_bytes': traffic['dst_bytes'],
            'duration': traffic['duration'],
            'prediction': prediction['prediction'],
            'confidence': prediction['confidence'],
            'severity': prediction['severity'],
            'description': prediction['description'],
            'timestamp': time.time()
        }
    
    def get_stats(self):
        """Get model statistics and detection summary."""
        if not self.detection_log:
            return {
                'model_trained': self.is_trained,
                'metrics': self.metrics,
                'total_detections': 0,
                'threat_breakdown': {},
                'recent_threats': []
            }
        
        # Count by category
        breakdown = {}
        for entry in self.detection_log:
            pred = entry['prediction']
            breakdown[pred] = breakdown.get(pred, 0) + 1
        
        threats = [e for e in self.detection_log if e['prediction'] != 'normal']
        
        return {
            'model_trained': self.is_trained,
            'metrics': self.metrics,
            'total_detections': len(self.detection_log),
            'total_threats': len(threats),
            'threat_breakdown': breakdown,
            'recent_threats': threats[-10:][::-1],
            'threat_rate': round(len(threats) / max(len(self.detection_log), 1) * 100, 2)
        }
    
    def load_model(self):
        """Load a trained model from disk."""
        try:
            self.model = joblib.load(self.model_path)
            if self.scaler_path and os.path.exists(self.scaler_path):
                self.scaler = joblib.load(self.scaler_path)
            self.is_trained = True
            return True
        except Exception:
            return False
    
    def reset(self):
        """Reset detection log."""
        self.detection_log = []
