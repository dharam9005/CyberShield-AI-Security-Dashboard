"""
Intrusion Detection System API Routes
"""

from flask import Blueprint, jsonify, request
import os

ids_bp = Blueprint('ids', __name__, url_prefix='/api/ids')

# Will be initialized by app.py
detector = None


def init_detector(det):
    """Initialize with detector instance."""
    global detector
    detector = det


@ids_bp.route('/train', methods=['POST'])
def train_model():
    """Train the IDS model on sample data."""
    try:
        data_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'sample_traffic.csv')
        metrics = detector.train(data_path)
        return jsonify({'success': True, 'metrics': metrics})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ids_bp.route('/predict', methods=['POST'])
def predict():
    """Classify a network traffic sample."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        features = data.get('features', {})
        result = detector.predict(features)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ids_bp.route('/live', methods=['GET'])
def live_traffic():
    """Get simulated live traffic with predictions."""
    try:
        count = request.args.get('count', 5, type=int)
        count = min(count, 20)
        
        traffic = [detector.generate_live_traffic() for _ in range(count)]
        return jsonify({'success': True, 'traffic': traffic})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ids_bp.route('/stats', methods=['GET'])
def stats():
    """Get model statistics and detection summary."""
    try:
        return jsonify({'success': True, 'stats': detector.get_stats()})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ids_bp.route('/reset', methods=['POST'])
def reset():
    """Reset detection log."""
    detector.reset()
    return jsonify({'success': True, 'message': 'Detection log reset'})
