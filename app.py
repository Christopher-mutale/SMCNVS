from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS
from scanner import NetworkScanner, CVEScanner, ReportGenerator
import os
import uuid
from datetime import datetime

app = Flask(__name__)
CORS(app)  # Enable CORS for API requests

# Store scan results temporarily
scan_results = {}
REPORTS_DIR = "reports"

# Create reports directory if it doesn't exist
if not os.path.exists(REPORTS_DIR):
    os.makedirs(REPORTS_DIR)


@app.route('/')
def index():
    """Serve the main web interface"""
    return render_template('index.html')


@app.route('/api/ping-sweep', methods=['POST'])
def ping_sweep():
    """Detect live hosts on a network"""
    try:
        data = request.json
        network = data.get('network')
        
        if not network:
            return jsonify({'error': 'Network range is required'}), 400
        
        scanner = NetworkScanner()
        live_hosts = scanner.ping_sweep(network)
        
        return jsonify({
            'success': True,
            'hosts': live_hosts,
            'count': len(live_hosts)
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan', methods=['POST'])
def scan():
    """Perform a scan on a single host"""
    try:
        data = request.json
        target = data.get('target')
        ports = data.get('ports', '1-1000')
        mode = data.get('mode', 'service')
        
        if not target:
            return jsonify({'error': 'Target is required'}), 400
        
        scanner = NetworkScanner()
        cve_scanner = CVEScanner()
        
        # Perform scan based on mode
        services = []
        os_info = []
        
        if mode == 'port':
            services = scanner.port_scan(target, ports)
        elif mode == 'service':
            services = scanner.service_scan(target, ports)
        elif mode == 'os':
            os_info = scanner.os_scan(target)
            services = scanner._get_services(target) if target in scanner.nm.all_hosts() else []
        else:  # full
            results = scanner.full_scan(target, ports)
            services = results['services']
            os_info = results['os']
        
        # Add CVEs for service and full modes
        vulnerable_count = 0
        if mode in ['service', 'full']:
            for svc in services:
                if svc['service'] and svc['version']:
                    cves = cve_scanner.search_cves(svc['service'], svc['version'])
                    svc['cves'] = cves
                    if cves:
                        vulnerable_count += 1
                else:
                    svc['cves'] = []
        
        # Generate unique scan ID
        scan_id = str(uuid.uuid4())
        
        # Store scan results
        scan_results[scan_id] = {
            'target': target,
            'scanMode': mode,
            'totalServices': len(services),
            'vulnerableServices': vulnerable_count,
            'services': services,
            'os': os_info,
            'timestamp': datetime.now().isoformat()
        }
        
        # Generate report
        report_filename = os.path.join(REPORTS_DIR, f"report_{scan_id}.md")
        report = ReportGenerator(report_filename)
        report.create_report(target)
        
        if os_info:
            report.append_os_info(os_info)
        
        for svc in services:
            report.append_service(svc, svc.get('cves', []))
        
        report.append_summary(len(services), vulnerable_count)
        report.finalize_report()
        
        # Return results with scan ID
        result = scan_results[scan_id].copy()
        result['scanId'] = scan_id
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan-multiple', methods=['POST'])
def scan_multiple():
    """Perform scans on multiple hosts"""
    try:
        data = request.json
        hosts = data.get('hosts', [])
        ports = data.get('ports', '1-1000')
        mode = data.get('mode', 'service')
        
        if not hosts:
            return jsonify({'error': 'Hosts list is required'}), 400
        
        scanner = NetworkScanner()
        cve_scanner = CVEScanner()
        
        all_results = []
        total_services = 0
        total_vulnerable = 0
        
        # Generate unique scan ID for the batch
        scan_id = str(uuid.uuid4())
        batch_report_filename = os.path.join(REPORTS_DIR, f"report_batch_{scan_id}.md")
        batch_report = ReportGenerator(batch_report_filename)
        batch_report.create_report(f"Network Range - {len(hosts)} hosts")
        
        for target in hosts:
            # Perform scan based on mode
            services = []
            os_info = []
            
            if mode == 'port':
                services = scanner.port_scan(target, ports)
            elif mode == 'service':
                services = scanner.service_scan(target, ports)
            elif mode == 'os':
                os_info = scanner.os_scan(target)
                services = scanner._get_services(target) if target in scanner.nm.all_hosts() else []
            else:  # full
                results = scanner.full_scan(target, ports)
                services = results['services']
                os_info = results['os']
            
            # Add CVEs for service and full modes
            vulnerable_count = 0
            if mode in ['service', 'full']:
                for svc in services:
                    if svc['service'] and svc['version']:
                        cves = cve_scanner.search_cves(svc['service'], svc['version'])
                        svc['cves'] = cves
                        if cves:
                            vulnerable_count += 1
                    else:
                        svc['cves'] = []
            
            total_services += len(services)
            total_vulnerable += vulnerable_count
            
            # Add to batch report
            batch_report.filename = batch_report_filename
            with open(batch_report_filename, 'a') as f:
                f.write(f"\n\n## Host: {target}\n\n")
            
            if os_info:
                batch_report.append_os_info(os_info)
            
            for svc in services:
                batch_report.append_service(svc, svc.get('cves', []))
            
            all_results.append({
                'target': target,
                'scanMode': mode,
                'totalServices': len(services),
                'vulnerableServices': vulnerable_count,
                'services': services,
                'os': os_info
            })
        
        # Finalize batch report
        batch_report.append_summary(total_services, total_vulnerable)
        batch_report.finalize_report()
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            'hosts': all_results,
            'totalHosts': len(hosts),
            'totalServices': total_services,
            'totalVulnerable': total_vulnerable
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/download-report/<scan_id>', methods=['GET'])
def download_report(scan_id):
    """Download a generated report"""
    try:
        # Check for single host report
        report_path = os.path.join(REPORTS_DIR, f"report_{scan_id}.md")
        
        # Check for batch report
        if not os.path.exists(report_path):
            report_path = os.path.join(REPORTS_DIR, f"report_batch_{scan_id}.md")
        
        if not os.path.exists(report_path):
            return jsonify({'error': 'Report not found'}), 404
        
        return send_file(
            report_path,
            as_attachment=True,
            download_name=f"security_report_{scan_id}.md",
            mimetype='text/markdown'
        )
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/reports', methods=['GET'])
def list_reports():
    """List all available reports"""
    try:
        reports = []
        for filename in os.listdir(REPORTS_DIR):
            if filename.endswith('.md'):
                filepath = os.path.join(REPORTS_DIR, filename)
                stat = os.stat(filepath)
                reports.append({
                    'filename': filename,
                    'size': stat.st_size,
                    'created': datetime.fromtimestamp(stat.st_ctime).isoformat()
                })
        
        return jsonify({'reports': reports})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/cleanup-old-reports', methods=['POST'])
def cleanup_reports():
    """Clean up old reports (older than specified days)"""
    try:
        data = request.json
        days = data.get('days', 7)
        
        import time
        current_time = time.time()
        deleted_count = 0
        
        for filename in os.listdir(REPORTS_DIR):
            if filename.endswith('.md'):
                filepath = os.path.join(REPORTS_DIR, filename)
                file_age = current_time - os.path.getctime(filepath)
                
                # Convert days to seconds
                if file_age > (days * 24 * 3600):
                    os.remove(filepath)
                    deleted_count += 1
        
        return jsonify({
            'success': True,
            'deleted': deleted_count
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)