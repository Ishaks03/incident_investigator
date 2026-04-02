"""
Story Generator Module
Uses Google Gemini AI to generate human-readable attack stories.
"""

import os
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Try to import Google Generative AI
GEMINI_AVAILABLE = False
try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    logger.warning("google-generativeai not installed. AI story generation unavailable.")

# Try to load environment variables
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    logger.warning("python-dotenv not installed. Set GEMINI_API_KEY environment variable manually.")


class StoryGenerator:
    """Generates human-readable attack stories using AI or fallback templates."""
    
    def __init__(self):
        """Initialize StoryGenerator and configure Gemini API if available."""
        self.model = None
        self.api_configured = False
        self._configure_api()
    
    def _configure_api(self):
        """Configure Google Gemini API with the API key."""
        if not GEMINI_AVAILABLE:
            logger.warning("Gemini library not available. Using fallback template.")
            return
        
        api_key = os.getenv("GEMINI_API_KEY")
        
        if not api_key or api_key == "your_free_gemini_api_key_here":
            logger.warning("GEMINI_API_KEY not set or still has placeholder value. Using fallback template.")
            logger.info("Get your free API key at: https://aistudio.google.com")
            return
        
        try:
            genai.configure(api_key=api_key)
            self.model = genai.GenerativeModel("gemini-1.5-flash")
            self.api_configured = True
            logger.info("Gemini API configured successfully")
        except Exception as e:
            logger.error(f"Failed to configure Gemini API: {e}")
            self.model = None
    
    def generate_attack_story(
        self, 
        clusters: List[Dict[str, Any]],
        mitre_techniques: List[Dict[str, Any]],
        alert_summary: Dict[str, Any]
    ) -> str:
        """
        Generate an attack story from correlated and mapped data.
        
        Args:
            clusters: List of correlation clusters with MITRE mappings
            mitre_techniques: Summary of all MITRE techniques
            alert_summary: Summary statistics of alerts
            
        Returns:
            Markdown-formatted attack story
        """
        if self.api_configured and self.model:
            try:
                story = self._generate_with_gemini(clusters, mitre_techniques, alert_summary)
                if story:
                    return story
            except Exception as e:
                logger.error(f"Gemini API error: {e}. Using fallback template.")
        
        # Use fallback template if API fails or is not configured
        return self._generate_fallback_story(clusters, mitre_techniques, alert_summary)
    
    def _build_prompt(
        self,
        clusters: List[Dict[str, Any]],
        mitre_techniques: List[Dict[str, Any]],
        alert_summary: Dict[str, Any]
    ) -> str:
        """
        Build a detailed prompt for Gemini API.
        
        Args:
            clusters: Correlation clusters data
            mitre_techniques: MITRE technique mappings
            alert_summary: Alert statistics
            
        Returns:
            Formatted prompt string
        """
        # Format clusters for the prompt
        clusters_text = ""
        for i, cluster in enumerate(clusters, 1):
            clusters_text += f"\n### Cluster {i}: {cluster.get('pattern', 'Unknown')}\n"
            clusters_text += f"- Correlation ID: {cluster.get('correlation_id', 'N/A')}\n"
            clusters_text += f"- Timeline: {cluster.get('timeline_start', 'N/A')} to {cluster.get('timeline_end', 'N/A')}\n"
            clusters_text += f"- Affected Assets: {', '.join(cluster.get('affected_assets', []))}\n"
            clusters_text += f"- Involved Users: {', '.join(cluster.get('involved_users', []))}\n"
            clusters_text += f"- Source IPs: {', '.join(cluster.get('source_ips', []))}\n"
            clusters_text += f"- Severity: {cluster.get('severity', 'Medium')}\n"
            clusters_text += f"- Alert Count: {cluster.get('alert_count', 0)}\n"
            
            # Add alert details
            clusters_text += "- Alerts:\n"
            for alert in cluster.get('alerts', [])[:5]:  # Limit to first 5 for prompt size
                clusters_text += f"  * [{alert.get('timestamp', '')}] {alert.get('event_type', '')}: {alert.get('description', '')[:100]}\n"
        
        # Format MITRE techniques
        techniques_text = ""
        for tech in mitre_techniques:
            techniques_text += f"- {tech.get('technique_id')}: {tech.get('technique_name')} ({tech.get('tactic_name')})\n"
            techniques_text += f"  Evidence: {tech.get('evidence', 'N/A')}\n"
        
        prompt = f"""You are a senior SOC (Security Operations Center) analyst. Analyze the following security incident data and generate a comprehensive attack story report.

## Alert Summary
- Total Alerts: {alert_summary.get('total_alerts', 0)}
- Severity Distribution: {alert_summary.get('severity_distribution', {})}
- Time Range: {alert_summary.get('time_range', {}).get('start', 'N/A')} to {alert_summary.get('time_range', {}).get('end', 'N/A')}
- Unique Source IPs: {alert_summary.get('unique_sources', 0)}
- Unique Hosts: {alert_summary.get('unique_hosts', 0)}

## Correlated Alert Clusters
{clusters_text}

## MITRE ATT&CK Techniques Identified
{techniques_text}

---

Generate a detailed incident report in the following EXACT format. Use markdown formatting:

## Incident Summary
(Write 2-3 sentences providing a high-level overview of what happened in this security incident)

## Attack Timeline
(Provide a chronological list of events with timestamps as bullet points, describing what the attacker did at each stage)

## Attacker Objectives
(Analyze and explain what the attacker was likely trying to achieve based on the evidence)

## MITRE ATT&CK Mapping
(Create a table with columns: Tactic | Technique ID | Technique Name | Evidence)

## Affected Assets
(List all hostnames, IP addresses, and users that were involved or compromised)

## Severity Assessment
(Provide an overall severity rating - Critical, High, Medium, or Low - with detailed justification)

## Recommended Response Actions
(Provide a numbered list of immediate containment and remediation steps the SOC team should take)

## Analyst Notes
(Note any anomalies, uncertainties, gaps in the data, or points that require human review)

Be specific, technical, and actionable in your analysis. Reference specific alert IDs and timestamps where relevant."""

        return prompt
    
    def _generate_with_gemini(
        self,
        clusters: List[Dict[str, Any]],
        mitre_techniques: List[Dict[str, Any]],
        alert_summary: Dict[str, Any]
    ) -> Optional[str]:
        """
        Generate attack story using Gemini API.
        
        Args:
            clusters: Correlation clusters data
            mitre_techniques: MITRE technique mappings
            alert_summary: Alert statistics
            
        Returns:
            Generated story text or None on failure
        """
        prompt = self._build_prompt(clusters, mitre_techniques, alert_summary)
        
        try:
            response = self.model.generate_content(prompt)
            
            if response and response.text:
                logger.info("Successfully generated attack story with Gemini AI")
                return response.text
            else:
                logger.warning("Gemini returned empty response")
                return None
                
        except Exception as e:
            error_msg = str(e).lower()
            
            if 'quota' in error_msg or 'rate' in error_msg:
                logger.error("Gemini API quota exceeded. Using fallback template.")
            elif 'api key' in error_msg or 'authentication' in error_msg:
                logger.error("Gemini API authentication error. Check your API key.")
            else:
                logger.error(f"Gemini API error: {e}")
            
            return None
    
    def _generate_fallback_story(
        self,
        clusters: List[Dict[str, Any]],
        mitre_techniques: List[Dict[str, Any]],
        alert_summary: Dict[str, Any]
    ) -> str:
        """
        Generate attack story using fallback template.
        
        Args:
            clusters: Correlation clusters data
            mitre_techniques: MITRE technique mappings
            alert_summary: Alert statistics
            
        Returns:
            Template-based story text
        """
        # Collect all data for the template
        all_assets = set()
        all_users = set()
        all_sources = set()
        all_alerts = []
        highest_severity = 'Low'
        severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}
        
        patterns_found = []
        
        for cluster in clusters:
            all_assets.update(cluster.get('affected_assets', []))
            all_users.update(cluster.get('involved_users', []))
            all_sources.update(cluster.get('source_ips', []))
            all_alerts.extend(cluster.get('alerts', []))
            patterns_found.append(cluster.get('pattern', 'Unknown'))
            
            cluster_sev = cluster.get('severity', 'Low')
            if severity_order.get(cluster_sev, 0) > severity_order.get(highest_severity, 0):
                highest_severity = cluster_sev
        
        # Sort alerts by timestamp
        all_alerts = sorted(all_alerts, key=lambda x: x.get('timestamp', ''))
        
        # Build timeline text
        timeline_text = ""
        for alert in all_alerts[:15]:  # Limit to 15 entries
            timeline_text += f"- **{alert.get('timestamp', 'Unknown')}** - {alert.get('event_type', 'Unknown')}: {alert.get('description', 'No description')}\n"
        
        # Build MITRE table
        mitre_table = "| Tactic | Technique ID | Technique Name | Evidence |\n"
        mitre_table += "|--------|--------------|----------------|----------|\n"
        for tech in mitre_techniques:
            evidence = tech.get('evidence', 'N/A')[:50] + "..." if len(tech.get('evidence', '')) > 50 else tech.get('evidence', 'N/A')
            mitre_table += f"| {tech.get('tactic_name', 'Unknown')} | {tech.get('technique_id', 'N/A')} | {tech.get('technique_name', 'Unknown')} | {evidence} |\n"
        
        # Build recommended actions based on patterns
        response_actions = self._generate_response_actions(patterns_found, all_users, all_assets, all_sources)
        
        # Determine attacker objectives
        objectives = self._determine_objectives(patterns_found)
        
        # Build the fallback story
        story = f"""## Incident Summary

A multi-stage security incident was detected involving {alert_summary.get('total_alerts', 0)} alerts across {len(all_assets)} systems. The attack patterns identified include: {', '.join(set(patterns_found))}. The incident timeline spans from {alert_summary.get('time_range', {}).get('start', 'Unknown')} to {alert_summary.get('time_range', {}).get('end', 'Unknown')}.

## Attack Timeline

{timeline_text}

## Attacker Objectives

{objectives}

## MITRE ATT&CK Mapping

{mitre_table}

## Affected Assets

**Hostnames:** {', '.join(all_assets) if all_assets else 'None identified'}

**Users:** {', '.join(all_users) if all_users else 'None identified'}

**Source IPs:** {', '.join(all_sources) if all_sources else 'None identified'}

## Severity Assessment

**Overall Severity: {highest_severity}**

Justification: This assessment is based on the attack patterns detected ({', '.join(set(patterns_found))}), the number of affected systems ({len(all_assets)}), and the presence of {alert_summary.get('severity_distribution', {}).get('Critical', 0)} critical alerts. {self._get_severity_justification(highest_severity, patterns_found)}

## Recommended Response Actions

{response_actions}

## Analyst Notes

⚠️ **Note:** This report was generated using a template-based fallback system because AI generation was unavailable. For enhanced analysis with more contextual insights, configure your Gemini API key.

**Gaps in Analysis:**
- Manual correlation verification recommended
- Additional log sources may provide more context
- User behavior analysis not performed
- Endpoint detection data not included

**Points Requiring Human Review:**
- Verify legitimacy of user activities during the incident timeframe
- Check for additional indicators of compromise not captured in alerts
- Assess business impact of affected systems
- Determine if data exfiltration was successful

---
*Report generated at {datetime.now().isoformat()} using fallback template*
"""
        
        return story
    
    def _determine_objectives(self, patterns: List[str]) -> str:
        """Determine attacker objectives based on detected patterns."""
        objectives = []
        
        pattern_set = set(p.lower() for p in patterns)
        
        if any('brute' in p or 'credential' in p for p in pattern_set):
            objectives.append("**Credential Theft:** The attacker attempted to gain unauthorized access through password guessing or credential harvesting.")
        
        if any('recon' in p or 'scan' in p or 'discovery' in p for p in pattern_set):
            objectives.append("**Network Reconnaissance:** The attacker performed discovery activities to map the network and identify targets.")
        
        if any('privilege' in p or 'escalation' in p for p in pattern_set):
            objectives.append("**Privilege Escalation:** The attacker sought to elevate their access privileges to gain administrative control.")
        
        if any('lateral' in p or 'movement' in p for p in pattern_set):
            objectives.append("**Lateral Movement:** The attacker moved through the network to access additional systems and expand their foothold.")
        
        if any('exfil' in p or 'data' in p or 'transfer' in p for p in pattern_set):
            objectives.append("**Data Theft:** The attacker's ultimate goal appears to be exfiltrating sensitive data from the organization.")
        
        if any('persist' in p or 'backdoor' in p or 'account' in p for p in pattern_set):
            objectives.append("**Persistence:** The attacker established mechanisms to maintain long-term access to the compromised environment.")
        
        if not objectives:
            objectives.append("**Unknown/Multi-purpose:** The attacker's specific objectives could not be determined from available data. The activity may be part of a larger campaign or automated scanning.")
        
        return '\n\n'.join(objectives)
    
    def _generate_response_actions(
        self, 
        patterns: List[str], 
        users: set, 
        assets: set,
        sources: set
    ) -> str:
        """Generate recommended response actions based on incident details."""
        actions = []
        action_num = 1
        
        # Always include isolation
        if assets:
            actions.append(f"{action_num}. **Isolate Affected Systems:** Immediately isolate the following hosts from the network: {', '.join(assets)}")
            action_num += 1
        
        # Block source IPs
        if sources:
            actions.append(f"{action_num}. **Block Malicious IPs:** Add the following IP addresses to firewall blocklists: {', '.join(sources)}")
            action_num += 1
        
        # User account actions
        if users:
            actions.append(f"{action_num}. **Reset User Credentials:** Force password reset for compromised accounts: {', '.join(users)}")
            action_num += 1
            actions.append(f"{action_num}. **Review Account Activity:** Audit all recent activity for users: {', '.join(users)}")
            action_num += 1
        
        pattern_set = set(p.lower() for p in patterns)
        
        # Pattern-specific actions
        if any('brute' in p for p in pattern_set):
            actions.append(f"{action_num}. **Enable Account Lockout:** Implement or strengthen account lockout policies after failed login attempts")
            action_num += 1
        
        if any('lateral' in p for p in pattern_set):
            actions.append(f"{action_num}. **Segment Network:** Review and strengthen network segmentation between affected systems")
            action_num += 1
        
        if any('exfil' in p or 'data' in p for p in pattern_set):
            actions.append(f"{action_num}. **Assess Data Loss:** Identify what data may have been accessed or exfiltrated and initiate breach response procedures")
            action_num += 1
        
        if any('backdoor' in p or 'account' in p or 'persist' in p for p in pattern_set):
            actions.append(f"{action_num}. **Remove Persistence:** Search for and remove unauthorized user accounts, scheduled tasks, and startup items")
            action_num += 1
        
        # Standard actions
        actions.append(f"{action_num}. **Preserve Evidence:** Capture memory dumps and disk images from affected systems before remediation")
        action_num += 1
        
        actions.append(f"{action_num}. **Update Detection Rules:** Create new SIEM rules based on observed TTPs to detect similar attacks")
        action_num += 1
        
        actions.append(f"{action_num}. **Conduct Post-Incident Review:** Schedule a lessons-learned session after containment is complete")
        
        return '\n'.join(actions)
    
    def _get_severity_justification(self, severity: str, patterns: List[str]) -> str:
        """Get justification text for severity rating."""
        justifications = {
            'Critical': "Immediate response required. Evidence suggests active compromise with potential data exfiltration or system control by threat actors.",
            'High': "Urgent response needed. Attack progression indicates serious security breach requiring immediate containment measures.",
            'Medium': "Timely response recommended. Suspicious activity detected but full compromise not confirmed. Investigation should be prioritized.",
            'Low': "Standard investigation timeline appropriate. Activity may be benign or represents early-stage reconnaissance with no confirmed impact."
        }
        return justifications.get(severity, "Severity assessment requires additional context.")
