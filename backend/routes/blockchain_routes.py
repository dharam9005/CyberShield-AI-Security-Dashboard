"""
Blockchain Data Integrity API Routes
"""

from flask import Blueprint, jsonify, request

blockchain_bp = Blueprint('blockchain', __name__, url_prefix='/api/blockchain')

# Will be initialized by app.py
blockchain = None


def init_blockchain(bc):
    """Initialize with blockchain instance."""
    global blockchain
    blockchain = bc


@blockchain_bp.route('/chain', methods=['GET'])
def get_chain():
    """Get the full blockchain."""
    try:
        return jsonify({
            'success': True,
            'chain': blockchain.get_chain(),
            'length': len(blockchain.chain)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@blockchain_bp.route('/add', methods=['POST'])
def add_file():
    """Add a file record to the blockchain."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        filename = data.get('filename', 'unnamed_file')
        content = data.get('content', '')
        metadata = data.get('metadata', {})
        
        result = blockchain.add_file_record(filename, content, metadata=metadata)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@blockchain_bp.route('/verify', methods=['POST'])
def verify_file():
    """Verify a file's integrity against the blockchain."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        filename = data.get('filename', '')
        content = data.get('content', '')
        
        result = blockchain.verify_file_integrity(filename, content)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@blockchain_bp.route('/validate', methods=['GET'])
def validate_chain():
    """Validate the entire blockchain."""
    try:
        result = blockchain.validate_chain()
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@blockchain_bp.route('/tamper/<int:block_index>', methods=['POST'])
def tamper_block(block_index):
    """Simulate tampering with a block (demo only)."""
    try:
        result = blockchain.tamper_block(block_index)
        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@blockchain_bp.route('/records', methods=['GET'])
def get_records():
    """Get all file records from the blockchain."""
    try:
        records = blockchain.get_file_records()
        return jsonify({'success': True, 'records': records})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@blockchain_bp.route('/stats', methods=['GET'])
def stats():
    """Get blockchain statistics."""
    try:
        return jsonify({'success': True, 'stats': blockchain.get_stats()})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
