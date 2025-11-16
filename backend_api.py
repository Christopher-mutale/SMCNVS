from flask import Flask, render_template, request, jsonify, send_file
from scanner import NetworkScanner, CVEScanner, ReportGenerator

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def scan():
    data = request.json
    target = data['target']
    ports = data['ports']
    
    scanner = NetworkScanner()
    cve_scanner = CVEScanner()
    
    results = scanner.full_scan(target, ports)
    
    vulnerable_count = 0
    for svc in results['services']:
        cves = cve_scanner.search_cves(svc['service'], svc['version'])
        svc['cves'] = cves
        if cves:
            vulnerable_count += 1
    
    return jsonify({
        'target': target,
        'totalServices': len(results['services']),
        'vulnerableServices': vulnerable_count,
        'services': results['services']
    })

@app.route('/download-report')
def download():
    return send_file('report.md', as_attachment=True)

if __name__ == '__main__':
    app.run(debug=True)