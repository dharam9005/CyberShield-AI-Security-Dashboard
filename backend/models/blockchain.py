"""
Blockchain-Based Data Integrity Verification System
Custom blockchain implementation for file integrity tracking with SHA-256 hashing.
"""

import hashlib
import json
import time
import os


class Block:
    """A single block in the blockchain."""
    
    def __init__(self, index, timestamp, data, previous_hash, nonce=0):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.nonce = nonce
        self.hash = self.calculate_hash()
    
    def calculate_hash(self):
        """Calculate SHA-256 hash of the block."""
        block_string = json.dumps({
            'index': self.index,
            'timestamp': self.timestamp,
            'data': self.data,
            'previous_hash': self.previous_hash,
            'nonce': self.nonce
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()
    
    def to_dict(self):
        """Convert block to dictionary."""
        return {
            'index': self.index,
            'timestamp': self.timestamp,
            'data': self.data,
            'previous_hash': self.previous_hash,
            'nonce': self.nonce,
            'hash': self.hash
        }


class Blockchain:
    """Blockchain for data integrity verification."""
    
    def __init__(self, difficulty=2):
        """Initialize blockchain with genesis block."""
        self.chain = []
        self.difficulty = difficulty
        self.pending_records = []
        self.integrity_log = []
        
        # Create genesis block
        self._create_genesis_block()
    
    def _create_genesis_block(self):
        """Create the first block in the chain."""
        genesis_data = {
            'type': 'genesis',
            'message': 'CyberShield Blockchain - Genesis Block',
            'created_by': 'CyberShield System'
        }
        genesis_block = Block(0, time.time(), genesis_data, "0" * 64)
        self.chain.append(genesis_block)
    
    def get_latest_block(self):
        """Get the most recent block in the chain."""
        return self.chain[-1]
    
    def proof_of_work(self, block):
        """Simple proof of work - find nonce that produces hash with leading zeros."""
        target = "0" * self.difficulty
        while not block.hash.startswith(target):
            block.nonce += 1
            block.hash = block.calculate_hash()
        return block
    
    def add_file_record(self, filename, file_content=None, file_hash=None, metadata=None):
        """Add a file's integrity record to the blockchain.
        
        Args:
            filename: Name of the file
            file_content: Content of the file (will be hashed)
            file_hash: Pre-computed hash (optional, overrides content hashing)
            metadata: Additional metadata dict
            
        Returns:
            dict with block info
        """
        # Compute file hash
        if file_hash is None and file_content is not None:
            if isinstance(file_content, str):
                file_content = file_content.encode()
            file_hash = hashlib.sha256(file_content).hexdigest()
        elif file_hash is None:
            file_hash = hashlib.sha256(f"empty-{time.time()}".encode()).hexdigest()
        
        data = {
            'type': 'file_record',
            'filename': filename,
            'file_hash': file_hash,
            'file_size': len(file_content) if file_content else 0,
            'recorded_at': time.time(),
            'metadata': metadata or {}
        }
        
        previous_block = self.get_latest_block()
        new_block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            data=data,
            previous_hash=previous_block.hash
        )
        
        # Proof of work
        new_block = self.proof_of_work(new_block)
        self.chain.append(new_block)
        
        return {
            'block_index': new_block.index,
            'block_hash': new_block.hash,
            'file_hash': file_hash,
            'filename': filename,
            'timestamp': new_block.timestamp,
            'nonce': new_block.nonce,
            'message': f'File "{filename}" added to blockchain at block #{new_block.index}'
        }
    
    def verify_file_integrity(self, filename, file_content=None, file_hash=None):
        """Verify a file's integrity against the blockchain.
        
        Args:
            filename: Name of the file to verify
            file_content: Current content to verify
            file_hash: Pre-computed hash to verify
            
        Returns:
            dict with verification result
        """
        if file_hash is None and file_content is not None:
            if isinstance(file_content, str):
                file_content = file_content.encode()
            file_hash = hashlib.sha256(file_content).hexdigest()
        
        # Find the file in the blockchain
        file_blocks = []
        for block in self.chain:
            if isinstance(block.data, dict) and block.data.get('filename') == filename:
                file_blocks.append(block)
        
        if not file_blocks:
            result = {
                'verified': False,
                'status': 'NOT_FOUND',
                'message': f'File "{filename}" not found in blockchain',
                'filename': filename,
                'timestamp': time.time()
            }
            self.integrity_log.append(result)
            return result
        
        # Get the most recent record
        latest_record = file_blocks[-1]
        stored_hash = latest_record.data.get('file_hash', '')
        
        if file_hash and stored_hash == file_hash:
            result = {
                'verified': True,
                'status': 'INTACT',
                'message': f'File "{filename}" integrity verified - No tampering detected',
                'filename': filename,
                'stored_hash': stored_hash,
                'current_hash': file_hash,
                'block_index': latest_record.index,
                'recorded_at': latest_record.data.get('recorded_at'),
                'timestamp': time.time()
            }
        else:
            result = {
                'verified': False,
                'status': 'TAMPERED',
                'message': f'⚠️ ALERT: File "{filename}" has been TAMPERED with!',
                'filename': filename,
                'stored_hash': stored_hash,
                'current_hash': file_hash,
                'block_index': latest_record.index,
                'recorded_at': latest_record.data.get('recorded_at'),
                'timestamp': time.time()
            }
        
        self.integrity_log.append(result)
        return result
    
    def validate_chain(self):
        """Validate the entire blockchain integrity."""
        errors = []
        
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]
            
            # Check hash validity
            if current.hash != current.calculate_hash():
                errors.append({
                    'block': i,
                    'error': 'Block hash is invalid (data may have been modified)',
                    'expected': current.calculate_hash(),
                    'actual': current.hash
                })
            
            # Check chain linkage
            if current.previous_hash != previous.hash:
                errors.append({
                    'block': i,
                    'error': 'Chain is broken (previous hash mismatch)',
                    'expected': previous.hash,
                    'actual': current.previous_hash
                })
        
        return {
            'valid': len(errors) == 0,
            'blocks_checked': len(self.chain),
            'errors': errors,
            'message': 'Blockchain is valid ✓' if not errors else f'Blockchain COMPROMISED - {len(errors)} error(s) found!'
        }
    
    def tamper_block(self, block_index):
        """Simulate tampering with a block (for demonstration).
        
        This deliberately corrupts a block to show how the blockchain
        detects integrity violations.
        """
        if block_index <= 0 or block_index >= len(self.chain):
            return {'error': 'Invalid block index'}
        
        block = self.chain[block_index]
        original_data = block.data.copy() if isinstance(block.data, dict) else block.data
        
        # Tamper with the data
        if isinstance(block.data, dict):
            block.data['TAMPERED'] = True
            block.data['tampered_at'] = time.time()
        
        # Note: We DON'T recalculate the hash — that's the point!
        # The hash no longer matches the data, making tampering detectable.
        
        return {
            'tampered_block': block_index,
            'message': f'Block #{block_index} has been tampered with! Run chain validation to detect.',
            'original_hash': block.hash,
            'data_modified': True
        }
    
    def get_chain(self):
        """Get the full blockchain as a list of dicts."""
        return [block.to_dict() for block in self.chain]
    
    def get_file_records(self):
        """Get all file records from the blockchain."""
        records = []
        for block in self.chain:
            if isinstance(block.data, dict) and block.data.get('type') == 'file_record':
                records.append({
                    'block_index': block.index,
                    'filename': block.data.get('filename'),
                    'file_hash': block.data.get('file_hash'),
                    'file_size': block.data.get('file_size'),
                    'recorded_at': block.data.get('recorded_at'),
                    'block_hash': block.hash
                })
        return records
    
    def get_stats(self):
        """Get blockchain statistics."""
        file_records = self.get_file_records()
        validation = self.validate_chain()
        
        return {
            'total_blocks': len(self.chain),
            'total_files': len(file_records),
            'chain_valid': validation['valid'],
            'difficulty': self.difficulty,
            'latest_block_hash': self.get_latest_block().hash,
            'integrity_checks': len(self.integrity_log),
            'tampering_detected': sum(1 for log in self.integrity_log if log.get('status') == 'TAMPERED')
        }
