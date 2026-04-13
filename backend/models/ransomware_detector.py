"""
Ransomware Detection Engine
Uses file entropy analysis and behavioral pattern matching to detect ransomware.
"""

import math
import os
import time
import random
from collections import Counter


class RansomwareDetector:
    """Detect potential ransomware through entropy analysis and pattern matching."""
    
    # Known ransomware file extensions
    SUSPICIOUS_EXTENSIONS = [
        '.encrypted', '.locked', '.crypto', '.crypt', '.enc', '.locky',
        '.cerber', '.zepto', '.odin', '.thor', '.aesir', '.zzzzz',
        '.micro', '.crypted', '.crinf', '.r5a', '.xrtn', '.xtbl',
        '.crypz', '.cryp1', '.crypt1', '.vault', '.petya', '.cry',
        '.wncry', '.wcry', '.wncryt', '.lock', '.darkness', '.ransomware'
    ]
    
    # Ransomware note patterns
    RANSOM_NOTE_PATTERNS = [
        'your files have been encrypted',
        'bitcoin', 'btc wallet',
        'pay ransom', 'decrypt your files',
        'private key', 'payment required',
        'files are encrypted', 'locked files',
        'restore your files', 'decryption tool',
        'tor browser', 'onion', 'dark web',
        'countdown', 'time limit', 'deadline'
    ]
    
    RISK_LEVELS = {
        'LOW': {'min': 0, 'max': 25, 'color': '#00ff88', 'label': 'Safe'},
        'MEDIUM': {'min': 25, 'max': 50, 'color': '#ffd700', 'label': 'Suspicious'},
        'HIGH': {'min': 50, 'max': 75, 'color': '#ff8c00', 'label': 'Dangerous'},
        'CRITICAL': {'min': 75, 'max': 100, 'color': '#ff3366', 'label': 'Ransomware Detected'}
    }
    
    def __init__(self):
        """Initialize the ransomware detector."""
        self.scan_history = []
        self.total_scans = 0
        self.threats_found = 0
    
    @staticmethod
    def calculate_entropy(data):
        """Calculate Shannon entropy of data.
        
        High entropy (close to 8 for bytes) indicates encrypted/compressed data.
        Normal text files have entropy around 4-5.
        
        Args:
            data: string or bytes data
            
        Returns:
            float: entropy value (0-8 for bytes, 0-log2(unique_chars) for strings)
        """
        if not data:
            return 0.0
        
        if isinstance(data, str):
            data = data.encode()
        
        # Count byte frequencies
        byte_counts = Counter(data)
        total = len(data)
        
        # Calculate Shannon entropy
        entropy = 0.0
        for count in byte_counts.values():
            probability = count / total
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return round(entropy, 4)
    
    def analyze_byte_distribution(self, data):
        """Analyze byte frequency distribution.
        
        Encrypted files have nearly uniform byte distributions.
        Normal files have non-uniform distributions.
        """
        if isinstance(data, str):
            data = data.encode()
        
        byte_counts = Counter(data)
        total = len(data)
        unique_bytes = len(byte_counts)
        
        # Calculate chi-square statistic for uniformity
        expected = total / 256
        chi_square = sum((count - expected) ** 2 / expected 
                        for count in byte_counts.values())
        
        # Uniformity score (0 = perfectly uniform = highly suspicious)
        # Normalized to 0-100
        max_chi = total * 255  # Approximate maximum
        uniformity = max(0, 100 - (chi_square / max(max_chi, 1)) * 100)
        
        return {
            'unique_bytes': unique_bytes,
            'total_bytes': total,
            'uniformity_score': round(uniformity, 2),
            'chi_square': round(chi_square, 2),
            'is_suspicious': uniformity > 70 and unique_bytes > 200
        }
    
    def check_extension(self, filename):
        """Check if filename has a suspicious extension."""
        if not filename:
            return {'suspicious': False, 'extension': '', 'reason': ''}
        
        _, ext = os.path.splitext(filename.lower())
        
        if ext in self.SUSPICIOUS_EXTENSIONS:
            return {
                'suspicious': True,
                'extension': ext,
                'reason': f'Known ransomware extension: {ext}'
            }
        
        # Check for double extensions (e.g., .pdf.encrypted)
        parts = filename.lower().split('.')
        if len(parts) > 2:
            last_ext = '.' + parts[-1]
            if last_ext in self.SUSPICIOUS_EXTENSIONS:
                return {
                    'suspicious': True,
                    'extension': last_ext,
                    'reason': f'Double extension with ransomware indicator: {".".join(parts[-2:])}'
                }
        
        return {'suspicious': False, 'extension': ext, 'reason': 'Extension appears normal'}
    
    def check_ransom_note(self, content):
        """Check if content contains ransomware note patterns."""
        if not content:
            return {'is_ransom_note': False, 'matches': [], 'score': 0}
        
        content_lower = content.lower()
        matches = []
        
        for pattern in self.RANSOM_NOTE_PATTERNS:
            if pattern in content_lower:
                matches.append(pattern)
        
        score = min(len(matches) * 20, 100)
        
        return {
            'is_ransom_note': len(matches) >= 2,
            'matches': matches,
            'match_count': len(matches),
            'score': score
        }
    
    def scan(self, filename=None, content=None):
        """Perform comprehensive ransomware scan on a file.
        
        Args:
            filename: Name of the file
            content: File content (string or bytes)
            
        Returns:
            dict with scan results including risk level
        """
        self.total_scans += 1
        risk_score = 0
        findings = []
        
        # 1. Entropy analysis
        entropy = self.calculate_entropy(content or '')
        max_entropy = 8.0
        entropy_percentage = (entropy / max_entropy) * 100
        
        if entropy > 7.0:
            risk_score += 40
            findings.append(f'Very high entropy ({entropy:.2f}/8.0) - Data appears encrypted')
        elif entropy > 6.0:
            risk_score += 25
            findings.append(f'High entropy ({entropy:.2f}/8.0) - Potentially compressed or encrypted')
        elif entropy > 5.0:
            risk_score += 10
            findings.append(f'Moderate entropy ({entropy:.2f}/8.0) - Within normal range')
        else:
            findings.append(f'Low entropy ({entropy:.2f}/8.0) - Normal text file')
        
        # 2. Byte distribution analysis
        byte_analysis = self.analyze_byte_distribution(content or '')
        if byte_analysis['is_suspicious']:
            risk_score += 20
            findings.append(f'Uniform byte distribution (score: {byte_analysis["uniformity_score"]}%) - Encryption indicator')
        
        # 3. Extension check
        ext_check = self.check_extension(filename or '')
        if ext_check['suspicious']:
            risk_score += 25
            findings.append(ext_check['reason'])
        
        # 4. Ransom note check
        note_check = self.check_ransom_note(content or '')
        if note_check['is_ransom_note']:
            risk_score += 30
            findings.append(f'Ransom note patterns detected: {", ".join(note_check["matches"][:3])}')
        elif note_check['match_count'] > 0:
            risk_score += note_check['score'] // 5
            findings.append(f'Minor suspicious patterns found ({note_check["match_count"]})')
        
        # Cap risk score at 100
        risk_score = min(risk_score, 100)
        
        # Determine risk level
        if risk_score >= 75:
            risk_level = 'CRITICAL'
        elif risk_score >= 50:
            risk_level = 'HIGH'
        elif risk_score >= 25:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'LOW'
        
        if risk_level in ('HIGH', 'CRITICAL'):
            self.threats_found += 1
        
        result = {
            'filename': filename or 'unknown',
            'risk_score': risk_score,
            'risk_level': risk_level,
            'risk_info': self.RISK_LEVELS[risk_level],
            'entropy': entropy,
            'entropy_max': max_entropy,
            'entropy_percentage': round(entropy_percentage, 2),
            'byte_analysis': byte_analysis,
            'extension_check': ext_check,
            'ransom_note_check': note_check,
            'findings': findings,
            'recommendation': self._get_recommendation(risk_level),
            'timestamp': time.time()
        }
        
        self.scan_history.append(result)
        if len(self.scan_history) > 500:
            self.scan_history = self.scan_history[-250:]
        
        return result
    
    def _get_recommendation(self, risk_level):
        """Get recommendation based on risk level."""
        recommendations = {
            'LOW': 'File appears safe. No action required.',
            'MEDIUM': 'File is suspicious. Recommend additional manual review.',
            'HIGH': 'File is likely dangerous. Quarantine recommended. Do not open.',
            'CRITICAL': '⚠️ RANSOMWARE DETECTED! Immediately isolate the system. Do not pay ransom. Contact cybersecurity team.'
        }
        return recommendations.get(risk_level, 'Unknown risk level')
    
    def run_demo_attack(self):
        """Simulate a ransomware attack scenario for demonstration.
        
        Returns a series of events showing how ransomware behaves.
        """
        events = []
        
        # Phase 1: Initial infection
        events.append({
            'phase': 'Initial Access',
            'time_offset': 0,
            'event': 'Malicious email attachment opened: invoice_2024.pdf.exe',
            'severity': 'HIGH',
            'details': 'User opened a phishing email with a disguised executable'
        })
        
        # Phase 2: Execution
        events.append({
            'phase': 'Execution',
            'time_offset': 2,
            'event': 'Payload executed - Ransomware binary loaded into memory',
            'severity': 'CRITICAL',
            'details': 'The executable drops and runs the ransomware payload'
        })
        
        # Phase 3: Discovery
        events.append({
            'phase': 'Discovery',
            'time_offset': 5,
            'event': 'File system enumeration started - Scanning for valuable files',
            'severity': 'HIGH',
            'details': 'Ransomware scans drives for documents, images, databases'
        })
        
        # Phase 4: Encryption
        file_types = ['.docx', '.xlsx', '.pdf', '.jpg', '.sql', '.pptx']
        for i, ext in enumerate(file_types):
            events.append({
                'phase': 'Encryption',
                'time_offset': 8 + i * 2,
                'event': f'Encrypting *{ext} files... ({random.randint(10, 200)} files affected)',
                'severity': 'CRITICAL',
                'details': f'AES-256 encryption applied to all {ext} files'
            })
        
        # Phase 5: Ransom note
        events.append({
            'phase': 'Ransom Demand',
            'time_offset': 22,
            'event': 'Ransom note dropped: README_TO_DECRYPT.txt',
            'severity': 'CRITICAL',
            'details': 'Demands 2.5 BTC payment within 72 hours or files are permanently deleted'
        })
        
        # Phase 6: Detection
        events.append({
            'phase': 'Detection',
            'time_offset': 24,
            'event': '🛡️ CyberShield DETECTED the attack! High entropy files flagged.',
            'severity': 'INFO',
            'details': 'Entropy analysis detected sudden mass encryption of files'
        })
        
        return {
            'attack_type': 'Simulated Ransomware Attack (Demo)',
            'ransomware_family': 'CryptoShield (Simulated)',
            'total_events': len(events),
            'events': events,
            'detection_time': '24 seconds',
            'files_affected': random.randint(150, 500),
            'ransom_amount': '2.5 BTC (~$150,000)',
            'message': 'This is a SIMULATED attack for educational purposes only.'
        }
    
    def get_stats(self):
        """Get scanning statistics."""
        risk_breakdown = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
        for scan in self.scan_history:
            level = scan.get('risk_level', 'LOW')
            risk_breakdown[level] = risk_breakdown.get(level, 0) + 1
        
        return {
            'total_scans': self.total_scans,
            'threats_found': self.threats_found,
            'risk_breakdown': risk_breakdown,
            'recent_scans': self.scan_history[-10:][::-1],
            'detection_rate': round(self.threats_found / max(self.total_scans, 1) * 100, 2)
        }
