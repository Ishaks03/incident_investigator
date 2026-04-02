"""
Alert Correlator Module
Groups and correlates related security alerts to identify attack patterns.
"""

import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Set
from collections import defaultdict
import uuid

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Time window for correlation (in minutes)
CORRELATION_WINDOW_MINUTES = 15

# Thresholds for pattern detection
BRUTE_FORCE_THRESHOLD = 5  # Failed logins from same IP
LATERAL_MOVEMENT_HOSTS = 2  # Same user on multiple hosts
PORT_SCAN_PORTS = 4  # Multiple ports from same source


class AlertCorrelator:
    """Correlates security alerts to identify attack patterns and clusters."""
    
    def __init__(self, time_window_minutes: int = CORRELATION_WINDOW_MINUTES):
        """
        Initialize AlertCorrelator with configuration.
        
        Args:
            time_window_minutes: Time window for grouping alerts (default 15 minutes)
        """
        self.time_window = timedelta(minutes=time_window_minutes)
        self.correlation_id_counter = 0
    
    def correlate(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Correlate alerts and identify attack patterns.
        
        Args:
            alerts: List of validated alert dictionaries
            
        Returns:
            List of correlation clusters with pattern labels
        """
        if not alerts:
            return []
        
        # Sort alerts by timestamp
        sorted_alerts = sorted(
            alerts,
            key=lambda x: x.get('timestamp_parsed', datetime.min)
        )
        
        # Detect various patterns
        clusters = []
        
        # Detect brute force attacks
        brute_force_clusters = self._detect_brute_force(sorted_alerts)
        clusters.extend(brute_force_clusters)
        
        # Detect lateral movement
        lateral_clusters = self._detect_lateral_movement(sorted_alerts)
        clusters.extend(lateral_clusters)
        
        # Detect privilege escalation
        priv_esc_clusters = self._detect_privilege_escalation(sorted_alerts)
        clusters.extend(priv_esc_clusters)
        
        # Detect data exfiltration
        exfil_clusters = self._detect_data_exfiltration(sorted_alerts)
        clusters.extend(exfil_clusters)
        
        # Detect reconnaissance/port scanning
        recon_clusters = self._detect_reconnaissance(sorted_alerts)
        clusters.extend(recon_clusters)
        
        # Group uncorrelated alerts
        correlated_alert_ids = set()
        for cluster in clusters:
            for alert in cluster['alerts']:
                correlated_alert_ids.add(alert['alert_id'])
        
        uncorrelated = [a for a in sorted_alerts if a['alert_id'] not in correlated_alert_ids]
        if uncorrelated:
            misc_cluster = self._create_cluster(
                uncorrelated,
                'Uncorrelated Activity',
                'Individual alerts not matching specific attack patterns'
            )
            clusters.append(misc_cluster)
        
        # Merge overlapping clusters and build attack chain
        merged_clusters = self._merge_into_attack_chain(clusters)
        
        logger.info(f"Identified {len(merged_clusters)} correlation clusters from {len(alerts)} alerts")
        
        return merged_clusters
    
    def _generate_correlation_id(self) -> str:
        """Generate a unique correlation ID."""
        self.correlation_id_counter += 1
        return f"COR-{self.correlation_id_counter:04d}-{uuid.uuid4().hex[:8].upper()}"
    
    def _create_cluster(
        self,
        alerts: List[Dict[str, Any]],
        pattern: str,
        description: str
    ) -> Dict[str, Any]:
        """
        Create a correlation cluster from a list of alerts.
        
        Args:
            alerts: List of alerts in this cluster
            pattern: Name of the detected pattern
            description: Human-readable description of the pattern
            
        Returns:
            Cluster dictionary with metadata
        """
        if not alerts:
            return None
        
        timestamps = [a.get('timestamp_parsed', datetime.min) for a in alerts]
        
        # Extract affected assets and users
        affected_assets = list(set(
            a.get('hostname', 'unknown') for a in alerts if a.get('hostname')
        ))
        
        involved_users = list(set(
            a.get('user', 'unknown') for a in alerts 
            if a.get('user') and a.get('user') != 'unknown'
        ))
        
        source_ips = list(set(
            a.get('source_ip', '') for a in alerts if a.get('source_ip')
        ))
        
        dest_ips = list(set(
            a.get('destination_ip', '') for a in alerts if a.get('destination_ip')
        ))
        
        # Determine overall severity (highest among alerts)
        severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}
        max_severity = max(
            alerts,
            key=lambda x: severity_order.get(x.get('severity', 'Low'), 0)
        ).get('severity', 'Medium')
        
        return {
            'correlation_id': self._generate_correlation_id(),
            'pattern': pattern,
            'description': description,
            'alerts': alerts,
            'alert_count': len(alerts),
            'timeline_start': min(timestamps).isoformat() if timestamps else None,
            'timeline_end': max(timestamps).isoformat() if timestamps else None,
            'affected_assets': affected_assets,
            'involved_users': involved_users,
            'source_ips': source_ips,
            'destination_ips': dest_ips,
            'severity': max_severity
        }
    
    def _detect_brute_force(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect brute force attack patterns.
        Multiple failed logins from same IP within time window.
        """
        clusters = []
        
        # Group by source IP
        by_source_ip = defaultdict(list)
        for alert in alerts:
            event_type = alert.get('event_type', '').lower()
            if 'failed' in event_type and 'login' in event_type:
                by_source_ip[alert.get('source_ip', '')].append(alert)
        
        for source_ip, ip_alerts in by_source_ip.items():
            if len(ip_alerts) >= BRUTE_FORCE_THRESHOLD:
                # Check time window
                time_buckets = self._bucket_by_time(ip_alerts)
                for bucket_alerts in time_buckets.values():
                    if len(bucket_alerts) >= BRUTE_FORCE_THRESHOLD:
                        cluster = self._create_cluster(
                            bucket_alerts,
                            'Brute Force Attack',
                            f'{len(bucket_alerts)} failed login attempts from {source_ip} within {CORRELATION_WINDOW_MINUTES} minutes'
                        )
                        if cluster:
                            clusters.append(cluster)
        
        return clusters
    
    def _detect_lateral_movement(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect lateral movement patterns.
        Same user appearing on multiple different hosts.
        """
        clusters = []
        
        # Group by user
        by_user = defaultdict(list)
        for alert in alerts:
            user = alert.get('user', '')
            if user and user != 'unknown':
                by_user[user].append(alert)
        
        for user, user_alerts in by_user.items():
            hosts = set(a.get('hostname', '') for a in user_alerts)
            
            # Check for lateral movement keywords
            lateral_alerts = [
                a for a in user_alerts 
                if any(keyword in a.get('event_type', '').lower() or 
                       keyword in a.get('description', '').lower()
                       for keyword in ['lateral', 'movement', 'ssh', 'rdp', 'psexec', 'remote'])
            ]
            
            if len(hosts) >= LATERAL_MOVEMENT_HOSTS and lateral_alerts:
                cluster = self._create_cluster(
                    lateral_alerts,
                    'Lateral Movement',
                    f'User {user} accessed {len(hosts)} different hosts: {", ".join(hosts)}'
                )
                if cluster:
                    clusters.append(cluster)
        
        return clusters
    
    def _detect_privilege_escalation(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect privilege escalation patterns.
        Process elevation events, sudo usage, or privilege keywords.
        """
        clusters = []
        
        priv_esc_keywords = [
            'privilege', 'escalation', 'sudo', 'elevation', 'admin',
            'root', 'elevated', 'su ', 'runas', 'setuid'
        ]
        
        priv_alerts = []
        for alert in alerts:
            event_type = alert.get('event_type', '').lower()
            description = alert.get('description', '').lower()
            process = alert.get('process', '').lower()
            
            if any(keyword in event_type or keyword in description or keyword in process 
                   for keyword in priv_esc_keywords):
                priv_alerts.append(alert)
        
        if priv_alerts:
            cluster = self._create_cluster(
                priv_alerts,
                'Privilege Escalation',
                f'Detected {len(priv_alerts)} privilege escalation attempts'
            )
            if cluster:
                clusters.append(cluster)
        
        return clusters
    
    def _detect_data_exfiltration(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect data exfiltration patterns.
        Large outbound transfers, sensitive file access followed by external transfer.
        """
        clusters = []
        
        exfil_keywords = [
            'exfiltration', 'exfil', 'upload', 'transfer', 'outbound',
            'large', 'data', 'sensitive', 'shadow', 'passwd', 'credential'
        ]
        
        exfil_alerts = []
        for alert in alerts:
            event_type = alert.get('event_type', '').lower()
            description = alert.get('description', '').lower()
            
            if any(keyword in event_type or keyword in description 
                   for keyword in exfil_keywords):
                exfil_alerts.append(alert)
        
        if exfil_alerts:
            cluster = self._create_cluster(
                exfil_alerts,
                'Data Exfiltration',
                f'Detected {len(exfil_alerts)} potential data exfiltration events'
            )
            if cluster:
                clusters.append(cluster)
        
        return clusters
    
    def _detect_reconnaissance(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect reconnaissance/port scanning patterns.
        Multiple destination ports from same source IP.
        """
        clusters = []
        
        recon_keywords = [
            'scan', 'port', 'sweep', 'recon', 'discovery', 'enumerate',
            'nmap', 'masscan', 'probe'
        ]
        
        recon_alerts = []
        for alert in alerts:
            event_type = alert.get('event_type', '').lower()
            description = alert.get('description', '').lower()
            process = alert.get('process', '').lower()
            
            if any(keyword in event_type or keyword in description or keyword in process 
                   for keyword in recon_keywords):
                recon_alerts.append(alert)
        
        if recon_alerts:
            cluster = self._create_cluster(
                recon_alerts,
                'Reconnaissance',
                f'Detected {len(recon_alerts)} reconnaissance/scanning events'
            )
            if cluster:
                clusters.append(cluster)
        
        return clusters
    
    def _bucket_by_time(self, alerts: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """
        Group alerts into time buckets based on correlation window.
        
        Args:
            alerts: List of alerts to bucket
            
        Returns:
            Dictionary mapping bucket keys to lists of alerts
        """
        buckets = defaultdict(list)
        
        for alert in alerts:
            ts = alert.get('timestamp_parsed', datetime.min)
            # Create bucket key based on time window
            bucket_key = ts.replace(
                minute=(ts.minute // CORRELATION_WINDOW_MINUTES) * CORRELATION_WINDOW_MINUTES,
                second=0,
                microsecond=0
            ).isoformat()
            buckets[bucket_key].append(alert)
        
        return buckets
    
    def _merge_into_attack_chain(
        self, 
        clusters: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Merge related clusters into a cohesive attack chain.
        
        Args:
            clusters: List of correlation clusters
            
        Returns:
            Merged list of clusters representing attack chain
        """
        if not clusters:
            return []
        
        # Sort clusters by timeline
        sorted_clusters = sorted(
            clusters,
            key=lambda x: x.get('timeline_start', '') or ''
        )
        
        # Assign attack chain phase to each cluster
        phase_order = [
            'Reconnaissance',
            'Brute Force Attack', 
            'Privilege Escalation',
            'Lateral Movement',
            'Data Exfiltration',
            'Uncorrelated Activity'
        ]
        
        for cluster in sorted_clusters:
            pattern = cluster.get('pattern', 'Unknown')
            if pattern in phase_order:
                cluster['attack_phase'] = phase_order.index(pattern) + 1
                cluster['attack_phase_name'] = f"Phase {cluster['attack_phase']}: {pattern}"
            else:
                cluster['attack_phase'] = 99
                cluster['attack_phase_name'] = f"Other: {pattern}"
        
        # Re-sort by attack phase
        sorted_clusters = sorted(
            sorted_clusters,
            key=lambda x: x.get('attack_phase', 99)
        )
        
        return sorted_clusters
    
    def get_attack_timeline(self, clusters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Generate a timeline of the attack based on correlated clusters.
        
        Args:
            clusters: List of correlation clusters
            
        Returns:
            List of timeline events
        """
        timeline = []
        
        for cluster in clusters:
            for alert in cluster.get('alerts', []):
                timeline.append({
                    'timestamp': alert.get('timestamp', ''),
                    'event_type': alert.get('event_type', 'Unknown'),
                    'description': alert.get('description', ''),
                    'hostname': alert.get('hostname', 'Unknown'),
                    'user': alert.get('user', 'Unknown'),
                    'severity': alert.get('severity', 'Medium'),
                    'pattern': cluster.get('pattern', 'Uncorrelated'),
                    'correlation_id': cluster.get('correlation_id', '')
                })
        
        # Sort by timestamp
        timeline = sorted(timeline, key=lambda x: x.get('timestamp', ''))
        
        return timeline
