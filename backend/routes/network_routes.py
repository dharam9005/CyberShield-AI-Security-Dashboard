"""
Network Security Simulator API Routes
"""

from flask import Blueprint, jsonify, request

network_bp = Blueprint('network', __name__, url_prefix='/api/network')

# Will be initialized by app.py
simulator = None


def init_simulator(sim):
    """Initialize with simulator instance."""
    global simulator
    simulator = sim


@network_bp.route('/topology', methods=['GET'])
def get_topology():
    """Get network topology."""
    try:
        return jsonify({'success': True, 'topology': simulator.get_topology()})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/attack', methods=['POST'])
def launch_attack():
    """Launch a simulated attack."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        attack_type = data.get('type', 'ddos')
        target_id = data.get('target', None)
        
        result = simulator.launch_attack(attack_type, target_id)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/firewall', methods=['GET'])
def get_firewall_rules():
    """Get firewall rules."""
    try:
        return jsonify({'success': True, 'rules': simulator.firewall_rules})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/firewall', methods=['POST'])
def add_firewall_rule():
    """Add a firewall rule."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        rule = simulator.add_firewall_rule(
            action=data.get('action', 'DENY'),
            protocol=data.get('protocol', 'TCP'),
            port=data.get('port', 0),
            source=data.get('source', 'any'),
            dest=data.get('dest', 'any'),
            description=data.get('description', '')
        )
        return jsonify({'success': True, 'rule': rule})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/firewall/<int:rule_id>', methods=['DELETE'])
def delete_firewall_rule(rule_id):
    """Delete a firewall rule."""
    try:
        result = simulator.remove_firewall_rule(rule_id)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/traffic', methods=['GET'])
def generate_traffic():
    """Generate simulated network traffic."""
    try:
        count = request.args.get('count', 3, type=int)
        count = min(count, 20)
        packets = [simulator.generate_traffic() for _ in range(count)]
        return jsonify({'success': True, 'packets': packets})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/logs', methods=['GET'])
def get_logs():
    """Get event logs."""
    try:
        limit = request.args.get('limit', 50, type=int)
        return jsonify({'success': True, 'logs': simulator.get_logs(limit)})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/reset', methods=['POST'])
def reset_network():
    """Reset network to normal state."""
    try:
        result = simulator.reset_network()
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/stats', methods=['GET'])
def stats():
    """Get network statistics."""
    try:
        return jsonify({'success': True, 'stats': simulator.get_stats()})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@network_bp.route('/attack-types', methods=['GET'])
def get_attack_types():
    """Get available attack types."""
    try:
        return jsonify({'success': True, 'attack_types': simulator.ATTACK_TYPES})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
