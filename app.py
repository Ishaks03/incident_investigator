"""
AI-Assisted Incident Investigation & Attack Story Generator
Flask Application Entry Point

A SOC (Security Operations Center) tool that:
- Ingests raw security alerts
- Correlates related alerts into attack patterns
- Maps activities to MITRE ATT&CK framework
- Generates human-readable attack stories using AI (Google Gemini)
- Produces actionable incident reports

100% FREE using Google Gemini API (get key at https://aistudio.google.com)
"""

import os
import json
import logging
from flask import Flask, request, jsonify, render_template, send_from_directory

from core.alert_ingestion import AlertIngestion
from core.alert_correlator import AlertCorrelator
from core.mitre_mapper import MitreMapper
from core.story_generator import StoryGenerator
from core.report_builder import ReportBuilder

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

# Initialize core components
alert_ingestion = AlertIngestion(data_dir='data')
alert_correlator = AlertCorrelator(time_window_minutes=15)
mitre_mapper = MitreMapper()
story_generator = StoryGenerator()
report_builder = ReportBuilder(reports_dir='data/reports')


@app.route('/')
def index():
    """Serve the main dashboard page."""
    return render_template('index.html')


@app.route('/static/<path:filename>')
def serve_static(filename):
    """Serve static files."""
    return send_from_directory('static', filename)


@app.route('/api/investigate', methods=['POST'])
def investigate():
    """
    Main investigation endpoint.
    Accepts alerts and runs the full analysis pipeline.
    
    Request body options:
    1. { "alerts": [...] }  - Direct array of alert objects
    2. { "file": "sample_alerts.json" } - Load from file
    
    Returns:
        Complete incident report JSON
    """
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({
                'error': 'No data provided',
                'message': 'Send JSON body with "alerts" array or "file" name'
            }), 400
        
        alerts = []
        
        # Option 1: Direct alerts array
        if 'alerts' in data:
            raw_alerts = data['alerts']
            if not raw_alerts:
                return jsonify({
                    'error': 'Empty alerts',
                    'message': 'The alerts array is empty. Provide at least one alert.'
                }), 400
            
            try:
                alerts = alert_ingestion.load_from_json(raw_alerts)
            except json.JSONDecodeError as e:
                return jsonify({
                    'error': 'Invalid JSON',
                    'message': f'Could not parse alerts: {str(e)}'
                }), 400
            except ValueError as e:
                return jsonify({
                    'error': 'Validation error',
                    'message': str(e)
                }), 400
        
        # Option 2: Load from file
        elif 'file' in data:
            filename = data['file']
            try:
                alerts = alert_ingestion.load_from_file(filename)
            except FileNotFoundError:
                return jsonify({
                    'error': 'File not found',
                    'message': f'Alert file "{filename}" not found in data directory'
                }), 404
            except json.JSONDecodeError as e:
                return jsonify({
                    'error': 'Invalid JSON file',
                    'message': f'Could not parse file: {str(e)}'
                }), 400
        
        else:
            return jsonify({
                'error': 'Invalid request',
                'message': 'Provide either "alerts" array or "file" name'
            }), 400
        
        if not alerts:
            return jsonify({
                'error': 'No valid alerts',
                'message': 'No alerts passed validation. Check alert format.',
                'warnings': alert_ingestion.get_warnings()
            }), 400
        
        # Get alert summary
        alert_summary = alert_ingestion.get_alert_summary(alerts)
        logger.info(f"Processing {len(alerts)} alerts")
        
        # Step 2: Correlate alerts
        clusters = alert_correlator.correlate(alerts)
        logger.info(f"Identified {len(clusters)} correlation clusters")
        
        # Step 3: Map to MITRE ATT&CK
        enriched_clusters = mitre_mapper.map_clusters(clusters)
        mitre_techniques = mitre_mapper.get_all_techniques_summary(enriched_clusters)
        logger.info(f"Mapped {len(mitre_techniques)} MITRE techniques")
        
        # Step 4: Generate attack story
        attack_story = story_generator.generate_attack_story(
            enriched_clusters,
            mitre_techniques,
            alert_summary
        )
        logger.info("Generated attack story")
        
        # Step 5: Build and save report
        report = report_builder.build_report(
            alerts=alerts,
            clusters=enriched_clusters,
            mitre_techniques=mitre_techniques,
            attack_story=attack_story,
            alert_summary=alert_summary
        )
        
        # Add processing warnings if any
        warnings = alert_ingestion.get_warnings()
        if warnings:
            report['warnings'] = warnings
        
        logger.info(f"Report {report.get('report_id')} generated successfully")
        
        return jsonify(report)
        
    except Exception as e:
        logger.exception("Investigation failed")
        return jsonify({
            'error': 'Investigation failed',
            'message': str(e)
        }), 500


@app.route('/api/reports', methods=['GET'])
def list_reports():
    """
    List all saved reports.
    
    Returns:
        Array of report summaries
    """
    try:
        reports = report_builder.list_reports()
        return jsonify(reports)
    except Exception as e:
        logger.exception("Failed to list reports")
        return jsonify({
            'error': 'Failed to list reports',
            'message': str(e)
        }), 500


@app.route('/api/reports/<report_id>', methods=['GET'])
def get_report(report_id):
    """
    Get a specific saved report by ID.
    
    Args:
        report_id: The report ID to retrieve
        
    Returns:
        Full report JSON or 404 if not found
    """
    try:
        report = report_builder.get_report(report_id)
        
        if report:
            return jsonify(report)
        else:
            return jsonify({
                'error': 'Report not found',
                'message': f'No report found with ID: {report_id}'
            }), 404
            
    except Exception as e:
        logger.exception(f"Failed to get report {report_id}")
        return jsonify({
            'error': 'Failed to get report',
            'message': str(e)
        }), 500


@app.route('/api/reports/<report_id>', methods=['DELETE'])
def delete_report(report_id):
    """
    Delete a saved report.
    
    Args:
        report_id: The report ID to delete
        
    Returns:
        Success message or 404 if not found
    """
    try:
        deleted = report_builder.delete_report(report_id)
        
        if deleted:
            return jsonify({
                'success': True,
                'message': f'Report {report_id} deleted'
            })
        else:
            return jsonify({
                'error': 'Report not found',
                'message': f'No report found with ID: {report_id}'
            }), 404
            
    except Exception as e:
        logger.exception(f"Failed to delete report {report_id}")
        return jsonify({
            'error': 'Failed to delete report',
            'message': str(e)
        }), 500


@app.route('/api/sample', methods=['GET'])
def get_sample_alerts():
    """
    Get sample alerts for testing.
    
    Returns:
        Sample alerts JSON array
    """
    try:
        alerts = alert_ingestion.load_from_file('sample_alerts.json')
        
        # Remove parsed timestamp (not JSON serializable)
        clean_alerts = []
        for alert in alerts:
            clean_alert = {k: v for k, v in alert.items() if k != 'timestamp_parsed'}
            clean_alerts.append(clean_alert)
        
        return jsonify(clean_alerts)
        
    except FileNotFoundError:
        return jsonify({
            'error': 'Sample file not found',
            'message': 'sample_alerts.json not found in data directory'
        }), 404
    except Exception as e:
        logger.exception("Failed to load sample alerts")
        return jsonify({
            'error': 'Failed to load sample',
            'message': str(e)
        }), 500


@app.route('/api/health', methods=['GET'])
def health_check():
    """
    Health check endpoint.
    
    Returns:
        Status of all components
    """
    gemini_status = "configured" if story_generator.api_configured else "not configured"
    
    return jsonify({
        'status': 'healthy',
        'components': {
            'alert_ingestion': 'ready',
            'alert_correlator': 'ready',
            'mitre_mapper': 'ready',
            'story_generator': gemini_status,
            'report_builder': 'ready'
        },
        'gemini_api': gemini_status,
        'note': 'Get free Gemini API key at https://aistudio.google.com' if gemini_status == 'not configured' else None
    })


@app.errorhandler(400)
def bad_request(e):
    """Handle 400 errors."""
    return jsonify({
        'error': 'Bad Request',
        'message': str(e)
    }), 400


@app.errorhandler(404)
def not_found(e):
    """Handle 404 errors."""
    return jsonify({
        'error': 'Not Found',
        'message': 'The requested resource was not found'
    }), 404


@app.errorhandler(500)
def internal_error(e):
    """Handle 500 errors."""
    return jsonify({
        'error': 'Internal Server Error',
        'message': 'An unexpected error occurred'
    }), 500


if __name__ == '__main__':
    # Create data directories if needed
    os.makedirs('data/reports', exist_ok=True)
    
    print("""
╔═══════════════════════════════════════════════════════════════════════╗
║   AI-Assisted Incident Investigation & Attack Story Generator         ║
╠═══════════════════════════════════════════════════════════════════════╣
║                                                                       ║
║   Dashboard:    http://127.0.0.1:5000                                 ║
║   API Docs:     http://127.0.0.1:5000/api/health                      ║
║                                                                       ║
║   FREE Gemini API Key: https://aistudio.google.com                    ║
║                                                                       ║
╚═══════════════════════════════════════════════════════════════════════╝
    """)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
