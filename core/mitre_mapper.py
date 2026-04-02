"""
MITRE ATT&CK Mapper Module
Maps alert activities to MITRE ATT&CK tactics and techniques.
"""

import logging
from typing import List, Dict, Any, Optional, Tuple

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Try to import mitreattack-python, use fallback if not available
MITRE_AVAILABLE = False
try:
    from mitreattack.stix20 import MitreAttackData
    MITRE_AVAILABLE = True
except ImportError:
    logger.warning("mitreattack-python not installed. Using built-in mapping.")

# Built-in keyword to MITRE technique mapping
# This serves as both primary mapping and fallback
KEYWORD_TECHNIQUE_MAP = {
    # Reconnaissance (TA0043)
    'port scan': ('T1046', 'Network Service Discovery', 'Discovery', 'TA0007'),
    'network sweep': ('T1046', 'Network Service Discovery', 'Discovery', 'TA0007'),
    'scan': ('T1046', 'Network Service Discovery', 'Discovery', 'TA0007'),
    'nmap': ('T1046', 'Network Service Discovery', 'Discovery', 'TA0007'),
    'recon': ('T1595', 'Active Scanning', 'Reconnaissance', 'TA0043'),
    'enumerate': ('T1046', 'Network Service Discovery', 'Discovery', 'TA0007'),
    'discovery': ('T1046', 'Network Service Discovery', 'Discovery', 'TA0007'),
    
    # Credential Access (TA0006)
    'failed login': ('T1110', 'Brute Force', 'Credential Access', 'TA0006'),
    'brute force': ('T1110', 'Brute Force', 'Credential Access', 'TA0006'),
    'password spray': ('T1110.003', 'Password Spraying', 'Credential Access', 'TA0006'),
    'credential': ('T1003', 'OS Credential Dumping', 'Credential Access', 'TA0006'),
    'password': ('T1110', 'Brute Force', 'Credential Access', 'TA0006'),
    'shadow': ('T1003.008', '/etc/passwd and /etc/shadow', 'Credential Access', 'TA0006'),
    'passwd': ('T1003.008', '/etc/passwd and /etc/shadow', 'Credential Access', 'TA0006'),
    
    # Initial Access (TA0001)
    'successful login': ('T1078', 'Valid Accounts', 'Initial Access', 'TA0001'),
    'ssh': ('T1021.004', 'SSH', 'Lateral Movement', 'TA0008'),
    'rdp': ('T1021.001', 'Remote Desktop Protocol', 'Lateral Movement', 'TA0008'),
    'phishing': ('T1566', 'Phishing', 'Initial Access', 'TA0001'),
    
    # Persistence (TA0003)
    'new user': ('T1136', 'Create Account', 'Persistence', 'TA0003'),
    'account created': ('T1136', 'Create Account', 'Persistence', 'TA0003'),
    'useradd': ('T1136.001', 'Local Account', 'Persistence', 'TA0003'),
    'backdoor': ('T1136', 'Create Account', 'Persistence', 'TA0003'),
    'scheduled task': ('T1053', 'Scheduled Task/Job', 'Persistence', 'TA0003'),
    'cron': ('T1053.003', 'Cron', 'Persistence', 'TA0003'),
    'registry': ('T1547.001', 'Registry Run Keys', 'Persistence', 'TA0003'),
    'startup': ('T1547', 'Boot or Logon Autostart Execution', 'Persistence', 'TA0003'),
    
    # Privilege Escalation (TA0004)
    'privilege escalation': ('T1548', 'Abuse Elevation Control Mechanism', 'Privilege Escalation', 'TA0004'),
    'sudo': ('T1548.003', 'Sudo and Sudo Caching', 'Privilege Escalation', 'TA0004'),
    'elevation': ('T1548', 'Abuse Elevation Control Mechanism', 'Privilege Escalation', 'TA0004'),
    'setuid': ('T1548.001', 'Setuid and Setgid', 'Privilege Escalation', 'TA0004'),
    'runas': ('T1134', 'Access Token Manipulation', 'Privilege Escalation', 'TA0004'),
    
    # Defense Evasion (TA0005)
    'log clear': ('T1070.001', 'Clear Windows Event Logs', 'Defense Evasion', 'TA0005'),
    'disable': ('T1562', 'Impair Defenses', 'Defense Evasion', 'TA0005'),
    'obfuscate': ('T1027', 'Obfuscated Files or Information', 'Defense Evasion', 'TA0005'),
    
    # Lateral Movement (TA0008)
    'lateral movement': ('T1021', 'Remote Services', 'Lateral Movement', 'TA0008'),
    'psexec': ('T1021.002', 'SMB/Windows Admin Shares', 'Lateral Movement', 'TA0008'),
    'remote': ('T1021', 'Remote Services', 'Lateral Movement', 'TA0008'),
    'wmi': ('T1047', 'Windows Management Instrumentation', 'Execution', 'TA0002'),
    
    # Collection (TA0009)
    'sensitive file': ('T1005', 'Data from Local System', 'Collection', 'TA0009'),
    'file access': ('T1005', 'Data from Local System', 'Collection', 'TA0009'),
    'archive': ('T1560', 'Archive Collected Data', 'Collection', 'TA0009'),
    'keylog': ('T1056.001', 'Keylogging', 'Collection', 'TA0009'),
    
    # Exfiltration (TA0010)
    'exfiltration': ('T1041', 'Exfiltration Over C2 Channel', 'Exfiltration', 'TA0010'),
    'exfil': ('T1041', 'Exfiltration Over C2 Channel', 'Exfiltration', 'TA0010'),
    'data transfer': ('T1048', 'Exfiltration Over Alternative Protocol', 'Exfiltration', 'TA0010'),
    'upload': ('T1041', 'Exfiltration Over C2 Channel', 'Exfiltration', 'TA0010'),
    'large outbound': ('T1048', 'Exfiltration Over Alternative Protocol', 'Exfiltration', 'TA0010'),
    
    # Command and Control (TA0011)
    'c2': ('T1071', 'Application Layer Protocol', 'Command and Control', 'TA0011'),
    'beacon': ('T1071', 'Application Layer Protocol', 'Command and Control', 'TA0011'),
    'reverse shell': ('T1059', 'Command and Scripting Interpreter', 'Execution', 'TA0002'),
    
    # Execution (TA0002)
    'powershell': ('T1059.001', 'PowerShell', 'Execution', 'TA0002'),
    'bash': ('T1059.004', 'Unix Shell', 'Execution', 'TA0002'),
    'script': ('T1059', 'Command and Scripting Interpreter', 'Execution', 'TA0002'),
    'malware': ('T1204', 'User Execution', 'Execution', 'TA0002'),
}

# Tactic color categories for frontend
TACTIC_COLORS = {
    'Reconnaissance': 'purple',
    'Initial Access': 'red',
    'Execution': 'red',
    'Persistence': 'red',
    'Privilege Escalation': 'orange',
    'Defense Evasion': 'orange',
    'Credential Access': 'orange',
    'Discovery': 'yellow',
    'Lateral Movement': 'yellow',
    'Collection': 'blue',
    'Exfiltration': 'blue',
    'Command and Control': 'blue',
    'Impact': 'red',
}


class MitreMapper:
    """Maps security alerts and correlation patterns to MITRE ATT&CK framework."""
    
    def __init__(self):
        """Initialize MitreMapper and attempt to load MITRE data."""
        self.mitre_data = None
        self.techniques_cache = {}
        self._load_mitre_data()
    
    def _load_mitre_data(self):
        """Attempt to load MITRE ATT&CK data from the library."""
        if not MITRE_AVAILABLE:
            logger.info("Using built-in MITRE mapping (mitreattack-python not available)")
            return
        
        try:
            # Try to use enterprise attack data
            self.mitre_data = MitreAttackData("enterprise-attack")
            logger.info("MITRE ATT&CK Enterprise data loaded successfully")
        except Exception as e:
            logger.warning(f"Could not load MITRE data: {e}. Using built-in mapping.")
            self.mitre_data = None
    
    def map_cluster(self, cluster: Dict[str, Any]) -> Dict[str, Any]:
        """
        Map a correlation cluster to MITRE ATT&CK techniques.
        
        Args:
            cluster: Correlation cluster dictionary
            
        Returns:
            Cluster enriched with MITRE ATT&CK mappings
        """
        techniques = []
        seen_techniques = set()
        
        # Analyze cluster pattern
        pattern = cluster.get('pattern', '').lower()
        pattern_technique = self._match_keywords(pattern)
        if pattern_technique and pattern_technique[0] not in seen_techniques:
            techniques.append(self._build_technique_entry(*pattern_technique, evidence=f"Pattern: {cluster.get('pattern')}"))
            seen_techniques.add(pattern_technique[0])
        
        # Analyze each alert in the cluster
        for alert in cluster.get('alerts', []):
            # Check event type
            event_type = alert.get('event_type', '').lower()
            event_technique = self._match_keywords(event_type)
            if event_technique and event_technique[0] not in seen_techniques:
                techniques.append(self._build_technique_entry(
                    *event_technique,
                    evidence=f"Event: {alert.get('event_type')}"
                ))
                seen_techniques.add(event_technique[0])
            
            # Check description
            description = alert.get('description', '').lower()
            desc_technique = self._match_keywords(description)
            if desc_technique and desc_technique[0] not in seen_techniques:
                techniques.append(self._build_technique_entry(
                    *desc_technique,
                    evidence=f"Description: {alert.get('description', '')[:50]}..."
                ))
                seen_techniques.add(desc_technique[0])
            
            # Check process
            process = alert.get('process', '').lower()
            proc_technique = self._match_keywords(process)
            if proc_technique and proc_technique[0] not in seen_techniques:
                techniques.append(self._build_technique_entry(
                    *proc_technique,
                    evidence=f"Process: {alert.get('process')}"
                ))
                seen_techniques.add(proc_technique[0])
        
        # If no techniques found, mark as unclassified
        if not techniques:
            techniques.append(self._build_technique_entry(
                'T0000',
                'Unclassified',
                'Unknown',
                'TA0000',
                evidence="No matching MITRE techniques identified"
            ))
        
        # Add techniques to cluster
        enriched_cluster = cluster.copy()
        enriched_cluster['mitre_techniques'] = techniques
        
        return enriched_cluster
    
    def map_clusters(self, clusters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Map multiple correlation clusters to MITRE ATT&CK.
        
        Args:
            clusters: List of correlation clusters
            
        Returns:
            List of clusters enriched with MITRE mappings
        """
        return [self.map_cluster(cluster) for cluster in clusters]
    
    def _match_keywords(self, text: str) -> Optional[Tuple[str, str, str, str]]:
        """
        Match text against keyword-to-technique mapping.
        
        Args:
            text: Text to search for keywords
            
        Returns:
            Tuple of (technique_id, technique_name, tactic_name, tactic_id) or None
        """
        if not text:
            return None
        
        text_lower = text.lower()
        
        for keyword, technique_info in KEYWORD_TECHNIQUE_MAP.items():
            if keyword in text_lower:
                return technique_info
        
        return None
    
    def _build_technique_entry(
        self,
        technique_id: str,
        technique_name: str,
        tactic_name: str,
        tactic_id: str,
        evidence: str = ""
    ) -> Dict[str, Any]:
        """
        Build a MITRE technique entry dictionary.
        
        Args:
            technique_id: MITRE technique ID (e.g., T1110)
            technique_name: Human-readable technique name
            tactic_name: Name of the tactic
            tactic_id: MITRE tactic ID (e.g., TA0006)
            evidence: Evidence string explaining the match
            
        Returns:
            Technique entry dictionary
        """
        # Build MITRE ATT&CK URL
        base_technique = technique_id.split('.')[0]  # Handle sub-techniques
        url = f"https://attack.mitre.org/techniques/{base_technique}/"
        if '.' in technique_id:
            sub = technique_id.split('.')[1]
            url = f"https://attack.mitre.org/techniques/{base_technique}/{sub}/"
        
        return {
            'technique_id': technique_id,
            'technique_name': technique_name,
            'tactic_name': tactic_name,
            'tactic_id': tactic_id,
            'url': url,
            'evidence': evidence,
            'color': TACTIC_COLORS.get(tactic_name, 'gray')
        }
    
    def get_technique_details(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """
        Get detailed information about a MITRE technique.
        
        Args:
            technique_id: MITRE technique ID
            
        Returns:
            Technique details dictionary or None
        """
        # Check cache first
        if technique_id in self.techniques_cache:
            return self.techniques_cache[technique_id]
        
        # Try to get from MITRE data if available
        if self.mitre_data:
            try:
                technique = self.mitre_data.get_technique_by_attack_id(technique_id)
                if technique:
                    details = {
                        'id': technique_id,
                        'name': technique.get('name', 'Unknown'),
                        'description': technique.get('description', ''),
                        'platforms': technique.get('x_mitre_platforms', []),
                        'detection': technique.get('x_mitre_detection', ''),
                    }
                    self.techniques_cache[technique_id] = details
                    return details
            except Exception as e:
                logger.debug(f"Could not fetch technique {technique_id}: {e}")
        
        # Fall back to built-in mapping
        for keyword, (tid, tname, tactic, tacticid) in KEYWORD_TECHNIQUE_MAP.items():
            if tid == technique_id:
                details = {
                    'id': technique_id,
                    'name': tname,
                    'description': f"Matched via keyword: {keyword}",
                    'platforms': ['Linux', 'Windows', 'macOS'],
                    'detection': 'Monitor for suspicious activity matching this pattern.',
                }
                self.techniques_cache[technique_id] = details
                return details
        
        return None
    
    def get_all_techniques_summary(
        self, 
        clusters: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Get a summary of all unique MITRE techniques across all clusters.
        
        Args:
            clusters: List of enriched correlation clusters
            
        Returns:
            List of unique technique summaries
        """
        techniques = {}
        
        for cluster in clusters:
            for tech in cluster.get('mitre_techniques', []):
                tid = tech.get('technique_id', '')
                if tid and tid not in techniques:
                    techniques[tid] = tech
                elif tid in techniques:
                    # Append additional evidence
                    existing = techniques[tid]
                    if tech.get('evidence') not in existing.get('evidence', ''):
                        existing['evidence'] = f"{existing.get('evidence', '')}; {tech.get('evidence', '')}"
        
        # Sort by tactic order (approximated by tactic_id)
        sorted_techniques = sorted(
            techniques.values(),
            key=lambda x: x.get('tactic_id', 'TA9999')
        )
        
        return sorted_techniques
    
    def generate_attack_matrix_view(
        self, 
        techniques: List[Dict[str, Any]]
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Organize techniques by tactic for matrix visualization.
        
        Args:
            techniques: List of technique dictionaries
            
        Returns:
            Dictionary mapping tactic names to lists of techniques
        """
        matrix = {}
        
        for tech in techniques:
            tactic = tech.get('tactic_name', 'Unknown')
            if tactic not in matrix:
                matrix[tactic] = []
            matrix[tactic].append(tech)
        
        return matrix
