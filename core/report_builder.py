"""
Report Builder Module
Assembles and saves final structured incident reports.
"""

import os
import json
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
import uuid

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Default reports directory
DEFAULT_REPORTS_DIR = 'data/reports'


class ReportBuilder:
    """Builds and saves structured incident reports."""
    
    def __init__(self, reports_dir: str = DEFAULT_REPORTS_DIR):
        """
        Initialize ReportBuilder with reports directory.
        
        Args:
            reports_dir: Directory path to save reports
        """
        self.reports_dir = reports_dir
        self._ensure_reports_dir()
    
    def _ensure_reports_dir(self):
        """Create reports directory if it doesn't exist."""
        try:
            os.makedirs(self.reports_dir, exist_ok=True)
            logger.info(f"Reports directory ready: {self.reports_dir}")
        except Exception as e:
            logger.error(f"Could not create reports directory: {e}")
    
    def _generate_report_id(self) -> str:
        """Generate a unique report ID."""
        date_str = datetime.now().strftime('%Y%m%d')
        unique_id = uuid.uuid4().hex[:6].upper()
        return f"RPT-{date_str}-{unique_id}"
    
    def build_report(
        self,
        alerts: List[Dict[str, Any]],
        clusters: List[Dict[str, Any]],
        mitre_techniques: List[Dict[str, Any]],
        attack_story: str,
        alert_summary: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Build a complete incident report.
        
        Args:
            alerts: Original list of alerts
            clusters: Correlated alert clusters with MITRE mappings
            mitre_techniques: Summary of all MITRE techniques
            attack_story: AI-generated or template attack story
            alert_summary: Alert statistics
            
        Returns:
            Complete report dictionary
        """
        report_id = self._generate_report_id()
        generated_at = datetime.now().isoformat()
        
        # Calculate overall severity
        severity = self._calculate_overall_severity(clusters, alerts)
        
        # Collect all affected assets
        affected_assets = self._collect_affected_assets(clusters)
        
        # Extract response actions from story
        response_actions = self._extract_response_actions(attack_story)
        
        # Build the report
        report = {
            'report_id': report_id,
            'generated_at': generated_at,
            'total_alerts': len(alerts),
            'severity': severity,
            'alert_summary': alert_summary,
            'clusters': self._sanitize_clusters(clusters),
            'mitre_techniques': mitre_techniques,
            'attack_story': attack_story,
            'affected_assets': affected_assets,
            'response_actions': response_actions,
            'timeline': self._build_timeline(clusters),
            'metadata': {
                'version': '1.0',
                'generator': 'AI-Assisted Incident Investigator',
                'ai_generated': 'gemini' in attack_story.lower() or '## Incident Summary' in attack_story
            }
        }
        
        # Save the report
        saved_path = self._save_report(report)
        if saved_path:
            report['saved_path'] = saved_path
        
        logger.info(f"Built report {report_id} with {len(alerts)} alerts and {len(clusters)} clusters")
        
        return report
    
    def _calculate_overall_severity(
        self, 
        clusters: List[Dict[str, Any]],
        alerts: List[Dict[str, Any]]
    ) -> str:
        """Calculate overall incident severity."""
        severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}
        max_severity = 'Low'
        
        # Check cluster severities
        for cluster in clusters:
            cluster_sev = cluster.get('severity', 'Low')
            if severity_order.get(cluster_sev, 0) > severity_order.get(max_severity, 0):
                max_severity = cluster_sev
        
        # Check individual alerts
        for alert in alerts:
            alert_sev = alert.get('severity', 'Low')
            if severity_order.get(alert_sev, 0) > severity_order.get(max_severity, 0):
                max_severity = alert_sev
        
        # Escalate if multiple high-severity clusters or patterns
        high_severity_clusters = sum(
            1 for c in clusters 
            if severity_order.get(c.get('severity', 'Low'), 0) >= 3
        )
        
        dangerous_patterns = ['Data Exfiltration', 'Lateral Movement', 'Privilege Escalation']
        dangerous_count = sum(
            1 for c in clusters 
            if c.get('pattern', '') in dangerous_patterns
        )
        
        if high_severity_clusters >= 2 and dangerous_count >= 2 and max_severity != 'Critical':
            max_severity = 'Critical'
        
        return max_severity
    
    def _collect_affected_assets(self, clusters: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Collect all affected assets from clusters."""
        hostnames = set()
        users = set()
        source_ips = set()
        dest_ips = set()
        
        for cluster in clusters:
            hostnames.update(cluster.get('affected_assets', []))
            users.update(cluster.get('involved_users', []))
            source_ips.update(cluster.get('source_ips', []))
            dest_ips.update(cluster.get('destination_ips', []))
        
        return {
            'hostnames': list(hostnames),
            'users': list(users),
            'source_ips': list(source_ips),
            'destination_ips': list(dest_ips),
            'total_unique_assets': len(hostnames),
            'total_unique_users': len(users)
        }
    
    def _extract_response_actions(self, story: str) -> List[str]:
        """Extract response actions from the attack story."""
        actions = []
        
        # Look for the response actions section
        if '## Recommended Response Actions' in story:
            try:
                section_start = story.index('## Recommended Response Actions')
                section_end = story.find('##', section_start + 1)
                if section_end == -1:
                    section_end = len(story)
                
                section = story[section_start:section_end]
                
                # Extract numbered items
                lines = section.split('\n')
                for line in lines:
                    line = line.strip()
                    # Match numbered list items (1. 2. etc.) or bullet points
                    if line and (line[0].isdigit() or line.startswith('-') or line.startswith('*')):
                        # Clean the line
                        if line[0].isdigit():
                            # Remove leading number and period
                            line = line.lstrip('0123456789.').strip()
                        else:
                            line = line.lstrip('-*').strip()
                        
                        if line and len(line) > 5:  # Skip very short lines
                            actions.append(line)
            except Exception as e:
                logger.debug(f"Could not extract response actions: {e}")
        
        # Provide default actions if none found
        if not actions:
            actions = [
                "Isolate affected systems from the network",
                "Reset credentials for involved user accounts",
                "Block identified malicious IP addresses",
                "Preserve evidence for forensic analysis",
                "Review and update detection rules"
            ]
        
        return actions
    
    def _build_timeline(self, clusters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Build a unified timeline from all clusters."""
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
                    'alert_id': alert.get('alert_id', '')
                })
        
        # Sort by timestamp
        timeline = sorted(timeline, key=lambda x: x.get('timestamp', ''))
        
        return timeline
    
    def _sanitize_clusters(self, clusters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Sanitize clusters for JSON serialization.
        Remove non-serializable objects like datetime.
        """
        sanitized = []
        
        for cluster in clusters:
            clean_cluster = {}
            for key, value in cluster.items():
                if key == 'alerts':
                    # Clean alerts
                    clean_alerts = []
                    for alert in value:
                        clean_alert = {}
                        for akey, avalue in alert.items():
                            if akey != 'timestamp_parsed':  # Skip datetime objects
                                clean_alert[akey] = avalue
                        clean_alerts.append(clean_alert)
                    clean_cluster[key] = clean_alerts
                elif not isinstance(value, datetime):
                    clean_cluster[key] = value
            sanitized.append(clean_cluster)
        
        return sanitized
    
    def _save_report(self, report: Dict[str, Any]) -> Optional[str]:
        """
        Save report to JSON file.
        
        Args:
            report: Report dictionary to save
            
        Returns:
            Path to saved file or None on failure
        """
        try:
            report_id = report.get('report_id', 'unknown')
            filename = f"{report_id}.json"
            filepath = os.path.join(self.reports_dir, filename)
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            
            logger.info(f"Report saved to {filepath}")
            return filepath
            
        except Exception as e:
            logger.error(f"Failed to save report: {e}")
            return None
    
    def list_reports(self) -> List[Dict[str, Any]]:
        """
        List all saved reports.
        
        Returns:
            List of report summaries
        """
        reports = []
        
        try:
            if not os.path.exists(self.reports_dir):
                return reports
            
            for filename in os.listdir(self.reports_dir):
                if filename.endswith('.json'):
                    filepath = os.path.join(self.reports_dir, filename)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            report = json.load(f)
                            reports.append({
                                'report_id': report.get('report_id', filename.replace('.json', '')),
                                'generated_at': report.get('generated_at', 'Unknown'),
                                'severity': report.get('severity', 'Unknown'),
                                'total_alerts': report.get('total_alerts', 0),
                                'filename': filename
                            })
                    except Exception as e:
                        logger.warning(f"Could not read report {filename}: {e}")
            
            # Sort by generation date (newest first)
            reports = sorted(reports, key=lambda x: x.get('generated_at', ''), reverse=True)
            
        except Exception as e:
            logger.error(f"Failed to list reports: {e}")
        
        return reports
    
    def get_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """
        Load a saved report by ID.
        
        Args:
            report_id: Report ID to load
            
        Returns:
            Report dictionary or None if not found
        """
        try:
            filename = f"{report_id}.json"
            filepath = os.path.join(self.reports_dir, filename)
            
            if not os.path.exists(filepath):
                # Try to find by partial match
                for f in os.listdir(self.reports_dir):
                    if report_id in f and f.endswith('.json'):
                        filepath = os.path.join(self.reports_dir, f)
                        break
                else:
                    return None
            
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
                
        except Exception as e:
            logger.error(f"Failed to load report {report_id}: {e}")
            return None
    
    def delete_report(self, report_id: str) -> bool:
        """
        Delete a saved report.
        
        Args:
            report_id: Report ID to delete
            
        Returns:
            True if deleted, False otherwise
        """
        try:
            filename = f"{report_id}.json"
            filepath = os.path.join(self.reports_dir, filename)
            
            if os.path.exists(filepath):
                os.remove(filepath)
                logger.info(f"Deleted report {report_id}")
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Failed to delete report {report_id}: {e}")
            return False
