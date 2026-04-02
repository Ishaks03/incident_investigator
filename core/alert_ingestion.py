"""
Alert Ingestion Module
Loads, validates, and normalizes raw security alerts from JSON files or API input.
"""

import json
import os
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional, Union

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Required fields for each alert
REQUIRED_FIELDS = [
    'alert_id',
    'timestamp',
    'source_ip',
    'destination_ip',
    'event_type',
    'severity',
    'description',
    'hostname',
    'user',
    'process',
    'raw_log'
]

# Valid severity levels
VALID_SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info']


class AlertIngestion:
    """Handles loading and validation of security alerts."""
    
    def __init__(self, data_dir: str = 'data'):
        """
        Initialize AlertIngestion with data directory path.
        
        Args:
            data_dir: Path to the data directory containing alert files
        """
        self.data_dir = data_dir
        self.warnings: List[str] = []
    
    def load_from_file(self, filename: str) -> List[Dict[str, Any]]:
        """
        Load alerts from a JSON file.
        
        Args:
            filename: Name of the JSON file in the data directory
            
        Returns:
            List of validated and normalized alert dictionaries
            
        Raises:
            FileNotFoundError: If the file does not exist
            json.JSONDecodeError: If the file contains invalid JSON
        """
        filepath = os.path.join(self.data_dir, filename)
        
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Alert file not found: {filepath}")
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                raw_alerts = json.load(f)
        except json.JSONDecodeError as e:
            raise json.JSONDecodeError(
                f"Invalid JSON in file {filename}: {str(e)}",
                e.doc,
                e.pos
            )
        
        if not isinstance(raw_alerts, list):
            raw_alerts = [raw_alerts]
        
        return self._process_alerts(raw_alerts)
    
    def load_from_json(self, raw_data: Union[List[Dict], Dict, str]) -> List[Dict[str, Any]]:
        """
        Load alerts from raw JSON data (dict, list, or JSON string).
        
        Args:
            raw_data: Alert data as dict, list of dicts, or JSON string
            
        Returns:
            List of validated and normalized alert dictionaries
        """
        # Handle JSON string input
        if isinstance(raw_data, str):
            try:
                raw_data = json.loads(raw_data)
            except json.JSONDecodeError as e:
                raise json.JSONDecodeError(
                    f"Invalid JSON input: {str(e)}",
                    e.doc,
                    e.pos
                )
        
        # Ensure we have a list
        if isinstance(raw_data, dict):
            raw_data = [raw_data]
        
        if not isinstance(raw_data, list):
            raise ValueError("Alert data must be a list of alert objects")
        
        return self._process_alerts(raw_data)
    
    def _process_alerts(self, raw_alerts: List[Dict]) -> List[Dict[str, Any]]:
        """
        Process, validate, and normalize a list of raw alerts.
        
        Args:
            raw_alerts: List of raw alert dictionaries
            
        Returns:
            List of validated and normalized alert dictionaries
        """
        self.warnings = []
        validated_alerts = []
        
        for idx, alert in enumerate(raw_alerts):
            try:
                validated_alert = self._validate_alert(alert, idx)
                if validated_alert:
                    normalized_alert = self._normalize_alert(validated_alert)
                    validated_alerts.append(normalized_alert)
            except Exception as e:
                warning = f"Alert at index {idx}: {str(e)} - Skipping"
                self.warnings.append(warning)
                logger.warning(warning)
        
        logger.info(f"Processed {len(validated_alerts)} valid alerts out of {len(raw_alerts)} total")
        
        if self.warnings:
            logger.warning(f"Encountered {len(self.warnings)} warnings during processing")
        
        return validated_alerts
    
    def _validate_alert(self, alert: Dict, index: int) -> Optional[Dict[str, Any]]:
        """
        Validate a single alert has all required fields.
        
        Args:
            alert: Raw alert dictionary
            index: Index of alert in the list (for error messages)
            
        Returns:
            Validated alert dictionary or None if invalid
        """
        if not isinstance(alert, dict):
            raise ValueError(f"Alert must be a dictionary, got {type(alert).__name__}")
        
        # Check for missing required fields
        missing_fields = [field for field in REQUIRED_FIELDS if field not in alert]
        
        if missing_fields:
            raise ValueError(f"Missing required fields: {', '.join(missing_fields)}")
        
        # Validate severity
        severity = alert.get('severity', '')
        if severity not in VALID_SEVERITIES:
            # Try to normalize common variations
            severity_lower = severity.lower()
            severity_map = {
                'critical': 'Critical',
                'crit': 'Critical',
                'high': 'High',
                'hi': 'High',
                'medium': 'Medium',
                'med': 'Medium',
                'low': 'Low',
                'lo': 'Low',
                'info': 'Info',
                'informational': 'Info'
            }
            if severity_lower in severity_map:
                alert['severity'] = severity_map[severity_lower]
            else:
                logger.warning(f"Alert {alert.get('alert_id', index)}: Invalid severity '{severity}', defaulting to 'Medium'")
                alert['severity'] = 'Medium'
        
        return alert
    
    def _normalize_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize alert fields to standard formats.
        
        Args:
            alert: Validated alert dictionary
            
        Returns:
            Normalized alert dictionary
        """
        normalized = alert.copy()
        
        # Normalize timestamp to ISO 8601 format
        normalized['timestamp'] = self._normalize_timestamp(alert['timestamp'])
        
        # Ensure all string fields are stripped of whitespace
        for field in ['alert_id', 'source_ip', 'destination_ip', 'event_type', 
                      'hostname', 'user', 'process']:
            if field in normalized and isinstance(normalized[field], str):
                normalized[field] = normalized[field].strip()
        
        # Add parsed timestamp for easier processing
        try:
            normalized['timestamp_parsed'] = datetime.fromisoformat(
                normalized['timestamp'].replace('Z', '+00:00')
            )
        except ValueError:
            normalized['timestamp_parsed'] = datetime.now()
        
        return normalized
    
    def _normalize_timestamp(self, timestamp: str) -> str:
        """
        Normalize timestamp to ISO 8601 format.
        
        Args:
            timestamp: Timestamp string in various formats
            
        Returns:
            ISO 8601 formatted timestamp string
        """
        if not timestamp:
            return datetime.now().isoformat()
        
        # Common timestamp formats to try
        formats = [
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%S.%f',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S.%f',
            '%d/%m/%Y %H:%M:%S',
            '%m/%d/%Y %H:%M:%S',
            '%b %d %H:%M:%S %Y',
            '%b %d %H:%M:%S',
        ]
        
        for fmt in formats:
            try:
                dt = datetime.strptime(timestamp, fmt)
                # If no year in format, use current year
                if '%Y' not in fmt and '%y' not in fmt:
                    dt = dt.replace(year=datetime.now().year)
                return dt.isoformat()
            except ValueError:
                continue
        
        # If parsing fails, return original (might already be ISO 8601)
        return timestamp
    
    def get_warnings(self) -> List[str]:
        """Return list of warnings generated during processing."""
        return self.warnings
    
    def get_alert_summary(self, alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate a summary of loaded alerts.
        
        Args:
            alerts: List of alert dictionaries
            
        Returns:
            Summary dictionary with counts and statistics
        """
        if not alerts:
            return {
                'total_alerts': 0,
                'severity_distribution': {},
                'event_types': {},
                'unique_sources': 0,
                'unique_hosts': 0,
                'time_range': None
            }
        
        severity_dist = {}
        event_types = {}
        sources = set()
        hosts = set()
        timestamps = []
        
        for alert in alerts:
            # Severity distribution
            sev = alert.get('severity', 'Unknown')
            severity_dist[sev] = severity_dist.get(sev, 0) + 1
            
            # Event type distribution
            evt = alert.get('event_type', 'Unknown')
            event_types[evt] = event_types.get(evt, 0) + 1
            
            # Unique sources and hosts
            sources.add(alert.get('source_ip', ''))
            hosts.add(alert.get('hostname', ''))
            
            # Timestamps
            if 'timestamp_parsed' in alert:
                timestamps.append(alert['timestamp_parsed'])
        
        time_range = None
        if timestamps:
            time_range = {
                'start': min(timestamps).isoformat(),
                'end': max(timestamps).isoformat()
            }
        
        return {
            'total_alerts': len(alerts),
            'severity_distribution': severity_dist,
            'event_types': event_types,
            'unique_sources': len(sources),
            'unique_hosts': len(hosts),
            'time_range': time_range
        }
