"""
Ransomware Detection API Routes
"""

from flask import Blueprint, jsonify, request
import os

ransomware_bp = Blueprint('ransomware', __name__, url_prefix='/api/ransomware')

# Will be initialized by app.py
detector = None


def init_detector(det):
    """Initialize with detector instance."""
    global detector
    detector = det


@ransomware_bp.route('/scan', methods=['POST'])
def scan_file():
    """Scan content for ransomware indicators."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        filename = data.get('filename', 'unknown')
        content = data.get('content', '')
        
        result = detector.scan(filename, content)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ransomware_bp.route('/scan-samples', methods=['GET'])
def scan_samples():
    """Scan the sample files for demonstration."""
    try:
        sample_dir = os.path.join(os.path.dirname(__file__), '..', 'data', 'sample_files')
        results = []
        
        if os.path.exists(sample_dir):
            for filename in os.listdir(sample_dir):
                filepath = os.path.join(sample_dir, filename)
                if os.path.isfile(filepath):
                    with open(filepath, 'r', errors='ignore') as f:
                        content = f.read()
                    result = detector.scan(filename, content)
                    results.append(result)
        
        return jsonify({'success': True, 'results': results, 'count': len(results)})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ransomware_bp.route('/demo', methods=['GET'])
def demo_attack():
    """Run a simulated ransomware attack demo."""
    try:
        result = detector.run_demo_attack()
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@ransomware_bp.route('/stats', methods=['GET'])
def stats():
    """Get scanning statistics."""
    try:
        return jsonify({'success': True, 'stats': detector.get_stats()})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
