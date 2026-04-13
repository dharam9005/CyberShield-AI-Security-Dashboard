"""
Network Security Simulator
Interactive network topology management with simulated attack scenarios.
"""

import random
import time
import math


class NetworkNode:
    """Represents a node in the network topology."""
    
    def __init__(self, node_id, name, node_type, x=0, y=0):
        self.id = node_id
        self.name = name
        self.type = node_type  # server, router, firewall, endpoint, switch
        self.x = x
        self.y = y
        self.status = 'online'  # online, offline, compromised, under_attack
        self.connections = []
        self.traffic_load = 0
        self.firewall_rules = []
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'type': self.type,
            'x': self.x,
            'y': self.y,
            'status': self.status,
            'connections': self.connections,
            'traffic_load': self.traffic_load
        }


class NetworkSimulator:
    """Simulate network topology and attack scenarios."""
    
    ATTACK_TYPES = {
        'ddos': {
            'name': 'DDoS Attack',
            'description': 'Distributed Denial of Service - Floods target with traffic',
            'severity': 'CRITICAL',
            'icon': '🌊',
            'phases': ['Botnet Activation', 'Traffic Amplification', 'Target Overwhelmed', 'Service Disruption']
        },
        'port_scan': {
            'name': 'Port Scanning',
            'description': 'Systematic scan of network ports to find vulnerabilities',
            'severity': 'MEDIUM',
            'icon': '🔍',
            'phases': ['Scan Initiated', 'Port Discovery', 'Service Identification', 'Vulnerability Mapping']
        },
        'mitm': {
            'name': 'Man-in-the-Middle',
            'description': 'Intercepts communication between two network nodes',
            'severity': 'HIGH',
            'icon': '👤',
            'phases': ['ARP Spoofing', 'Traffic Interception', 'Data Extraction', 'Session Hijacking']
        },
        'brute_force': {
            'name': 'Brute Force Attack',
            'description': 'Systematic attempt to guess authentication credentials',
            'severity': 'HIGH',
            'icon': '🔨',
            'phases': ['Target Selection', 'Password Spraying', 'Credential Testing', 'Access Attempt']
        },
        'sql_injection': {
            'name': 'SQL Injection',
            'description': 'Injection of malicious SQL queries through input fields',
            'severity': 'CRITICAL',
            'icon': '💉',
            'phases': ['Input Discovery', 'Payload Crafting', 'Query Injection', 'Data Exfiltration']
        }
    }
    
    def __init__(self):
        """Initialize with a default network topology."""
        self.nodes = {}
        self.connections = []
        self.packets = []
        self.event_log = []
        self.firewall_rules = []
        self.active_attacks = []
        
        self._create_default_topology()
    
    def _create_default_topology(self):
        """Create a default corporate network topology."""
        default_nodes = [
            ('internet', 'Internet', 'cloud', 400, 30),
            ('fw_main', 'Main Firewall', 'firewall', 400, 120),
            ('router_core', 'Core Router', 'router', 400, 210),
            ('switch_dmz', 'DMZ Switch', 'switch', 200, 300),
            ('switch_lan', 'LAN Switch', 'switch', 600, 300),
            ('web_server', 'Web Server', 'server', 100, 400),
            ('mail_server', 'Mail Server', 'server', 300, 400),
            ('db_server', 'Database Server', 'server', 200, 500),
            ('app_server', 'App Server', 'server', 500, 400),
            ('file_server', 'File Server', 'server', 700, 400),
            ('pc_1', 'Workstation 1', 'endpoint', 500, 500),
            ('pc_2', 'Workstation 2', 'endpoint', 650, 500),
            ('pc_3', 'Workstation 3', 'endpoint', 800, 400),
        ]
        
        for node_id, name, node_type, x, y in default_nodes:
            self.nodes[node_id] = NetworkNode(node_id, name, node_type, x, y)
        
        default_connections = [
            ('internet', 'fw_main'),
            ('fw_main', 'router_core'),
            ('router_core', 'switch_dmz'),
            ('router_core', 'switch_lan'),
            ('switch_dmz', 'web_server'),
            ('switch_dmz', 'mail_server'),
            ('switch_dmz', 'db_server'),
            ('switch_lan', 'app_server'),
            ('switch_lan', 'file_server'),
            ('switch_lan', 'pc_1'),
            ('switch_lan', 'pc_2'),
            ('switch_lan', 'pc_3'),
        ]
        
        for src, dst in default_connections:
            self.connections.append({'source': src, 'target': dst})
            if src in self.nodes:
                self.nodes[src].connections.append(dst)
            if dst in self.nodes:
                self.nodes[dst].connections.append(src)
        
        # Default firewall rules
        self.firewall_rules = [
            {'id': 1, 'action': 'ALLOW', 'protocol': 'TCP', 'port': 80, 'source': 'any', 'dest': 'web_server', 'description': 'Allow HTTP'},
            {'id': 2, 'action': 'ALLOW', 'protocol': 'TCP', 'port': 443, 'source': 'any', 'dest': 'web_server', 'description': 'Allow HTTPS'},
            {'id': 3, 'action': 'ALLOW', 'protocol': 'TCP', 'port': 25, 'source': 'any', 'dest': 'mail_server', 'description': 'Allow SMTP'},
            {'id': 4, 'action': 'DENY', 'protocol': 'TCP', 'port': 22, 'source': 'internet', 'dest': 'any', 'description': 'Block external SSH'},
            {'id': 5, 'action': 'DENY', 'protocol': 'TCP', 'port': 3389, 'source': 'internet', 'dest': 'any', 'description': 'Block external RDP'},
            {'id': 6, 'action': 'ALLOW', 'protocol': 'TCP', 'port': 3306, 'source': 'app_server', 'dest': 'db_server', 'description': 'Allow MySQL from App'},
        ]
    
    def get_topology(self):
        """Get the full network topology."""
        return {
            'nodes': [node.to_dict() for node in self.nodes.values()],
            'connections': self.connections,
            'firewall_rules': self.firewall_rules
        }
    
    def launch_attack(self, attack_type, target_id=None):
        """Launch a simulated attack on the network.
        
        Args:
            attack_type: Type of attack (ddos, port_scan, mitm, brute_force, sql_injection)
            target_id: ID of the target node (random if not specified)
            
        Returns:
            dict with attack simulation results
        """
        if attack_type not in self.ATTACK_TYPES:
            return {'error': f'Unknown attack type: {attack_type}'}
        
        attack_info = self.ATTACK_TYPES[attack_type]
        
        # Select target
        if target_id and target_id in self.nodes:
            target = self.nodes[target_id]
        else:
            # Pick a random server or endpoint target
            targets = [n for n in self.nodes.values() if n.type in ('server', 'endpoint')]
            target = random.choice(targets)
        
        # Generate attack events
        events = []
        packets = []
        
        attack_source = f"attacker_{random.randint(100, 999)}"
        src_ip = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        
        for i, phase in enumerate(attack_info['phases']):
            blocked = False
            
            # Check firewall rules
            if attack_type == 'ddos' and i >= 1:
                # DDoS generates massive traffic
                for _ in range(random.randint(5, 15)):
                    packets.append({
                        'source': 'internet',
                        'target': target.id,
                        'type': 'attack',
                        'protocol': random.choice(['TCP', 'UDP', 'ICMP']),
                        'size': random.randint(64, 1500),
                        'timestamp': time.time() + i * 2
                    })
            
            # Check if firewall blocks
            for rule in self.firewall_rules:
                if rule['action'] == 'DENY' and rule['source'] == 'internet':
                    if attack_type in ('brute_force', 'sql_injection') and i == 0:
                        blocked = True
                        break
            
            event = {
                'phase': phase,
                'phase_number': i + 1,
                'total_phases': len(attack_info['phases']),
                'time_offset': i * 3,
                'attack_type': attack_type,
                'source_ip': src_ip,
                'target': target.name,
                'target_id': target.id,
                'blocked': blocked,
                'severity': attack_info['severity'],
                'description': self._get_phase_description(attack_type, phase, target.name, src_ip),
                'timestamp': time.time() + i * 3
            }
            events.append(event)
            
            if blocked:
                events.append({
                    'phase': 'Firewall Block',
                    'phase_number': i + 2,
                    'total_phases': len(attack_info['phases']) + 1,
                    'time_offset': i * 3 + 1,
                    'attack_type': attack_type,
                    'source_ip': src_ip,
                    'target': target.name,
                    'target_id': target.id,
                    'blocked': True,
                    'severity': 'INFO',
                    'description': f'🛡️ Firewall blocked {attack_info["name"]} from {src_ip}',
                    'timestamp': time.time() + i * 3 + 1
                })
                break
        
        # Update target status
        if not any(e.get('blocked') for e in events):
            target.status = 'under_attack'
            target.traffic_load = min(100, target.traffic_load + random.randint(30, 70))
        
        # Create attack record
        attack_record = {
            'id': f'attack_{int(time.time())}_{random.randint(100, 999)}',
            'type': attack_type,
            'name': attack_info['name'],
            'icon': attack_info['icon'],
            'description': attack_info['description'],
            'severity': attack_info['severity'],
            'source_ip': src_ip,
            'target': target.name,
            'target_id': target.id,
            'events': events,
            'packets': packets,
            'blocked': any(e.get('blocked') for e in events),
            'start_time': time.time(),
            'total_phases': len(events)
        }
        
        self.active_attacks.append(attack_record)
        self.event_log.extend(events)
        self.packets.extend(packets)
        
        # Trim logs
        if len(self.event_log) > 500:
            self.event_log = self.event_log[-250:]
        if len(self.packets) > 1000:
            self.packets = self.packets[-500:]
        
        return attack_record
    
    def _get_phase_description(self, attack_type, phase, target_name, src_ip):
        """Generate detailed description for attack phase."""
        descriptions = {
            'ddos': {
                'Botnet Activation': f'Botnet of {random.randint(1000, 50000)} compromised hosts activated from {src_ip}',
                'Traffic Amplification': f'DNS amplification attack generating {random.randint(10, 100)} Gbps of traffic',
                'Target Overwhelmed': f'{target_name} receiving {random.randint(100000, 999999)} requests/second',
                'Service Disruption': f'{target_name} is unresponsive - Service unavailable (HTTP 503)'
            },
            'port_scan': {
                'Scan Initiated': f'SYN scan initiated from {src_ip} targeting {target_name}',
                'Port Discovery': f'Scanning ports 1-65535 on {target_name} - {random.randint(5, 20)} open ports found',
                'Service Identification': f'Service fingerprinting: SSH(22), HTTP(80), HTTPS(443), MySQL(3306)',
                'Vulnerability Mapping': f'Potential vulnerabilities identified on {target_name}: CVE-2024-{random.randint(1000, 9999)}'
            },
            'mitm': {
                'ARP Spoofing': f'ARP cache poisoning from {src_ip} - Impersonating gateway',
                'Traffic Interception': f'Intercepting traffic between {target_name} and Core Router',
                'Data Extraction': f'Captured {random.randint(50, 500)} packets containing sensitive data',
                'Session Hijacking': f'Active session hijacked on {target_name} - Credentials compromised'
            },
            'brute_force': {
                'Target Selection': f'SSH login on {target_name} targeted from {src_ip}',
                'Password Spraying': f'{random.randint(1000, 10000)} password combinations attempted',
                'Credential Testing': f'Testing stolen credential database against {target_name}',
                'Access Attempt': f'Authentication attempt #{random.randint(5000, 20000)} on {target_name}'
            },
            'sql_injection': {
                'Input Discovery': f'Web form input fields discovered on {target_name}',
                'Payload Crafting': f"SQL injection payload: ' OR 1=1; DROP TABLE users; --",
                'Query Injection': f'Malicious query executed on {target_name} database',
                'Data Exfiltration': f'{random.randint(1000, 50000)} database records exposed'
            }
        }
        return descriptions.get(attack_type, {}).get(phase, f'{phase} in progress on {target_name}')
    
    def add_firewall_rule(self, action, protocol, port, source, dest, description=''):
        """Add a firewall rule."""
        rule_id = max([r['id'] for r in self.firewall_rules], default=0) + 1
        rule = {
            'id': rule_id,
            'action': action.upper(),
            'protocol': protocol.upper(),
            'port': int(port),
            'source': source,
            'dest': dest,
            'description': description or f'{action} {protocol} port {port}'
        }
        self.firewall_rules.append(rule)
        
        self.event_log.append({
            'phase': 'Firewall Update',
            'description': f'New rule added: {rule["description"]}',
            'severity': 'INFO',
            'timestamp': time.time()
        })
        
        return rule
    
    def remove_firewall_rule(self, rule_id):
        """Remove a firewall rule by ID."""
        self.firewall_rules = [r for r in self.firewall_rules if r['id'] != rule_id]
        return {'removed': rule_id, 'remaining_rules': len(self.firewall_rules)}
    
    def reset_network(self):
        """Reset all nodes to normal status."""
        for node in self.nodes.values():
            node.status = 'online'
            node.traffic_load = random.randint(5, 30)
        self.active_attacks = []
        
        self.event_log.append({
            'phase': 'System Reset',
            'description': 'Network status reset to normal',
            'severity': 'INFO',
            'timestamp': time.time()
        })
        
        return {'message': 'Network reset to normal', 'nodes_reset': len(self.nodes)}
    
    def generate_traffic(self):
        """Generate simulated normal network traffic."""
        traffic_types = ['HTTP', 'HTTPS', 'DNS', 'SMTP', 'FTP', 'SSH', 'MySQL']
        
        # Pick random source and destination
        node_ids = list(self.nodes.keys())
        source = random.choice(node_ids)
        target = random.choice([n for n in node_ids if n != source])
        
        packet = {
            'source': source,
            'target': target,
            'type': 'normal',
            'protocol': random.choice(traffic_types),
            'size': random.randint(64, 1500),
            'timestamp': time.time()
        }
        
        # Update traffic loads
        if source in self.nodes:
            self.nodes[source].traffic_load = min(100, self.nodes[source].traffic_load + random.randint(1, 5))
        if target in self.nodes:
            self.nodes[target].traffic_load = min(100, self.nodes[target].traffic_load + random.randint(1, 5))
        
        # Gradually decrease loads
        for node in self.nodes.values():
            node.traffic_load = max(0, node.traffic_load - random.randint(0, 3))
        
        self.packets.append(packet)
        return packet
    
    def get_logs(self, limit=50):
        """Get recent event logs."""
        return {
            'events': self.event_log[-limit:][::-1],
            'total_events': len(self.event_log),
            'active_attacks': len(self.active_attacks),
            'packets_tracked': len(self.packets)
        }
    
    def get_stats(self):
        """Get network statistics."""
        node_statuses = {}
        for node in self.nodes.values():
            node_statuses[node.status] = node_statuses.get(node.status, 0) + 1
        
        return {
            'total_nodes': len(self.nodes),
            'total_connections': len(self.connections),
            'firewall_rules': len(self.firewall_rules),
            'active_attacks': len(self.active_attacks),
            'total_events': len(self.event_log),
            'node_statuses': node_statuses,
            'total_packets': len(self.packets)
        }
