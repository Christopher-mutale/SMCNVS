// Toggle scan type
document.querySelectorAll('input[name="scanType"]').forEach(radio => {
    radio.addEventListener('change', function() {
        const isSingle = this.value === 'single';
        document.getElementById('singleHostGroup').style.display = isSingle ? 'block' : 'none';
        document.getElementById('networkRangeGroup').style.display = isSingle ? 'none' : 'block';
        
        // Update required fields
        document.getElementById('targetIP').required = isSingle;
        document.getElementById('networkRange').required = !isSingle;
    });
});

// Toggle custom ports input
document.querySelectorAll('input[name="portOption"]').forEach(radio => {
    radio.addEventListener('change', function() {
        document.getElementById('customPortsGroup').style.display = 
            this.value === 'custom' ? 'block' : 'none';
    });
});

let liveHosts = [];
let selectedHosts = [];

// Form submission
document.getElementById('scanForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const scanType = document.querySelector('input[name="scanType"]:checked').value;
    const scanMode = document.querySelector('input[name="scanMode"]:checked').value;
    const portOption = document.querySelector('input[name="portOption"]:checked').value;
    let ports = '1-1000';
    
    if (portOption === 'custom') {
        const customPorts = document.getElementById('customPorts').value;
        if (customPorts) {
            ports = customPorts;
        }
    }

    // Show loading
    document.getElementById('loadingDiv').classList.add('active');
    document.getElementById('resultsContainer').classList.remove('active');
    document.getElementById('liveHostsContainer').classList.remove('active');
    document.getElementById('scanBtn').disabled = true;

    if (scanType === 'network') {
        const networkRange = document.getElementById('networkRange').value;
        
        // Update loading text
        document.getElementById('loadingText').textContent = 'Detecting live hosts...';
        document.getElementById('loadingSubtext').textContent = `Scanning network range: ${networkRange}`;
        
        // TODO: Replace with actual API call
        // const response = await fetch('/api/ping-sweep', {
        //     method: 'POST',
        //     headers: { 'Content-Type': 'application/json' },
        //     body: JSON.stringify({ network: networkRange })
        // });
        // const data = await response.json();
        // displayLiveHosts(data.hosts, ports, scanMode);
        
        // Simulate live host detection
        setTimeout(() => {
            const mockHosts = generateMockLiveHosts(networkRange);
            displayLiveHosts(mockHosts, ports, scanMode);
        }, 2000);
    } else {
        const targetIP = document.getElementById('targetIP').value;
        
        const modeText = {
            'port': 'Port Scan',
            'service': 'Service Detection',
            'os': 'System Scan',
            'full': 'Full Scan'
        };
        
        document.getElementById('loadingText').textContent = `${modeText[scanMode]} in progress...`;
        document.getElementById('loadingSubtext').textContent = `Target: ${targetIP}`;
        
        // TODO: Replace with actual API call
        // const response = await fetch('/api/scan', {
        //     method: 'POST',
        //     headers: { 'Content-Type': 'application/json' },
        //     body: JSON.stringify({ target: targetIP, ports: ports, mode: scanMode })
        // });
        // const data = await response.json();
        // displayResults(data);
        
        setTimeout(() => {
            displayResults(generateMockData(targetIP, scanMode));
        }, 3000);
    }
});

function generateMockLiveHosts(network) {
    const baseIP = network.split('/')[0].split('.').slice(0, 3).join('.');
    return [
        `${baseIP}.1`,
        `${baseIP}.10`,
        `${baseIP}.15`,
        `${baseIP}.20`,
        `${baseIP}.100`
    ];
}

function displayLiveHosts(hosts, ports, scanMode) {
    liveHosts = hosts;
    selectedHosts = [...hosts]; // Select all by default
    
    document.getElementById('loadingDiv').classList.remove('active');
    document.getElementById('liveHostsContainer').classList.add('active');
    document.getElementById('scanBtn').disabled = false;
    
    const hostsList = document.getElementById('liveHostsList');
    hostsList.innerHTML = hosts.map((host, index) => `
        <div class="host-item selected" data-host="${host}">
            <input type="checkbox" class="host-checkbox" data-host="${host}" checked>
            <div class="host-info">
                <div class="host-ip">${host}</div>
                <div class="host-status">Live</div>
            </div>
        </div>
    `).join('');
    
    // Add event listeners to checkboxes
    document.querySelectorAll('.host-checkbox').forEach(checkbox => {
        checkbox.addEventListener('change', function() {
            const host = this.dataset.host;
            const hostItem = this.closest('.host-item');
            
            if (this.checked) {
                selectedHosts.push(host);
                hostItem.classList.add('selected');
            } else {
                selectedHosts = selectedHosts.filter(h => h !== host);
                hostItem.classList.remove('selected');
            }
            
            // Update select all checkbox
            document.getElementById('selectAllHosts').checked = selectedHosts.length === liveHosts.length;
        });
    });
    
    // Store ports and scan mode for later use
    hostsList.dataset.ports = ports;
    hostsList.dataset.scanMode = scanMode;
}

// Select all hosts toggle
document.getElementById('selectAllHosts').addEventListener('change', function() {
    const checkboxes = document.querySelectorAll('.host-checkbox');
    checkboxes.forEach(checkbox => {
        checkbox.checked = this.checked;
        const host = checkbox.dataset.host;
        const hostItem = checkbox.closest('.host-item');
        
        if (this.checked) {
            hostItem.classList.add('selected');
            if (!selectedHosts.includes(host)) {
                selectedHosts.push(host);
            }
        } else {
            hostItem.classList.remove('selected');
            selectedHosts = [];
        }
    });
});

// Scan selected hosts button
document.getElementById('scanSelectedBtn').addEventListener('click', async function() {
    if (selectedHosts.length === 0) {
        alert('Please select at least one host to scan');
        return;
    }
    
    const ports = document.getElementById('liveHostsList').dataset.ports;
    const scanMode = document.getElementById('liveHostsList').dataset.scanMode;
    
    document.getElementById('liveHostsContainer').classList.remove('active');
    document.getElementById('loadingDiv').classList.add('active');
    document.getElementById('loadingText').textContent = 'Scanning selected hosts...';
    document.getElementById('loadingSubtext').textContent = `Scanning ${selectedHosts.length} host(s) with ${scanMode} mode`;
    
    // TODO: Replace with actual API call
    // const response = await fetch('/api/scan-multiple', {
    //     method: 'POST',
    //     headers: { 'Content-Type': 'application/json' },
    //     body: JSON.stringify({ hosts: selectedHosts, ports: ports, mode: scanMode })
    // });
    // const data = await response.json();
    // displayMultipleHostResults(data);
    
    // Simulate scanning multiple hosts
    setTimeout(() => {
        displayMultipleHostResults(selectedHosts, scanMode);
    }, 3000);
});

function displayMultipleHostResults(hosts, scanMode = 'service') {
    document.getElementById('loadingDiv').classList.remove('active');
    document.getElementById('resultsContainer').classList.add('active');
    
    const results = hosts.map(host => generateMockData(host, scanMode));
    
    // Display summary for all hosts
    const totalServices = results.reduce((sum, r) => sum + r.totalServices, 0);
    const totalVulnerable = results.reduce((sum, r) => sum + r.vulnerableServices, 0);
    
    const modeLabel = {
        'port': 'Port Scan',
        'service': 'Service Detection',
        'os': 'System Scan',
        'full': 'Full Scan'
    };
    
    const summaryBox = document.getElementById('summaryBox');
    summaryBox.innerHTML = `
        <h2>Network Scan Summary</h2>
        <p style="opacity: 0.9; margin-top: 10px;">Mode: ${modeLabel[scanMode]}</p>
        <div class="summary-stats">
            <div class="stat-item">
                <div class="stat-number">${hosts.length}</div>
                <div class="stat-label">Hosts Scanned</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">${totalServices}</div>
                <div class="stat-label">Total Services</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">${totalVulnerable}</div>
                <div class="stat-label">Total Vulnerabilities</div>
            </div>
        </div>
        <button class="btn download-btn" onclick="downloadReport()">Download Report</button>
    `;
    
    // Display results for each host
    const servicesDiv = document.getElementById('servicesResults');
    servicesDiv.innerHTML = results.map(result => {
        let osSection = '';
        if (result.os && result.os.length > 0) {
            osSection = `
                <div class="os-info-section" style="margin-bottom: 20px;">
                    <h3>🖥️ Operating System Detection</h3>
                    ${result.os.map(os => `
                        <div class="os-match">
                            <span class="os-name">${os.name}</span>
                            <span class="os-accuracy">${os.accuracy}%</span>
                        </div>
                    `).join('')}
                </div>
            `;
        }
        
        return `
            <div style="margin-bottom: 40px;">
                <h2 style="color: #667eea; margin-bottom: 20px; padding: 15px; background: #f8f9fa; border-radius: 8px;">
                    Host: ${result.target}
                </h2>
                ${osSection}
                ${result.services.map(svc => createServiceCard(svc, scanMode)).join('')}
            </div>
        `;
    }).join('');
}

function generateMockData(target, scanMode = 'service') {
    // Mock data - replace with actual API response
    const baseData = {
        target: target,
        scanMode: scanMode,
        totalServices: 5,
        vulnerableServices: 2,
        services: [
            {
                port: 22,
                service: 'SSH',
                version: scanMode !== 'port' ? 'OpenSSH 7.4' : '',
                state: 'open',
                cves: scanMode !== 'port' ? ['CVE-2023-38408', 'CVE-2023-51385'] : []
            },
            {
                port: 80,
                service: 'HTTP',
                version: scanMode !== 'port' ? 'Apache 2.4.41' : '',
                state: 'open',
                cves: []
            },
            {
                port: 443,
                service: 'HTTPS',
                version: scanMode !== 'port' ? 'Apache 2.4.41' : '',
                state: 'open',
                cves: scanMode !== 'port' ? ['CVE-2023-27522'] : []
            },
            {
                port: 3306,
                service: 'MySQL',
                version: scanMode !== 'port' ? 'MySQL 5.7.30' : '',
                state: 'open',
                cves: []
            },
            {
                port: 8080,
                service: 'HTTP-Proxy',
                version: scanMode !== 'port' ? 'Nginx 1.18.0' : '',
                state: 'open',
                cves: []
            }
        ]
    };
    
    // Add OS info for OS and full scans
    if (scanMode === 'os' || scanMode === 'full') {
        baseData.os = [
            { name: 'Linux 3.2 - 4.9', accuracy: '95' },
            { name: 'Ubuntu Linux', accuracy: '92' },
            { name: 'Linux 3.16 - 4.6', accuracy: '90' }
        ];
    }
    
    return baseData;
}

function displayResults(data) {
    document.getElementById('loadingDiv').classList.remove('active');
    document.getElementById('resultsContainer').classList.add('active');
    document.getElementById('scanBtn').disabled = false;

    // Display summary
    const summaryBox = document.getElementById('summaryBox');
    const riskLevel = getRiskLevel(data.vulnerableServices, data.totalServices);
    
    const modeLabel = {
        'port': 'Port Scan',
        'service': 'Service Detection',
        'os': 'System Scan',
        'full': 'Full Scan'
    };
    
    summaryBox.innerHTML = `
        <h2>Scan Summary for ${data.target}</h2>
        <p style="opacity: 0.9; margin-top: 10px;">Mode: ${modeLabel[data.scanMode] || 'Service Detection'}</p>
        <div class="summary-stats">
            <div class="stat-item">
                <div class="stat-number">${data.totalServices}</div>
                <div class="stat-label">Services Found</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">${data.vulnerableServices}</div>
                <div class="stat-label">Vulnerabilities</div>
            </div>
            <div class="stat-item">
                <div class="stat-number">${riskLevel}</div>
                <div class="stat-label">Risk Level</div>
            </div>
        </div>
        <button class="btn download-btn" onclick="downloadReport()">Download Report</button>
    `;

    // Display OS info if available
    let osSection = '';
    if (data.os && data.os.length > 0) {
        osSection = `
            <div class="os-info-section">
                <h3>🖥️ Operating System Detection</h3>
                ${data.os.map(os => `
                    <div class="os-match">
                        <span class="os-name">${os.name}</span>
                        <span class="os-accuracy">${os.accuracy}%</span>
                    </div>
                `).join('')}
            </div>
        `;
    }

    // Display services
    const servicesDiv = document.getElementById('servicesResults');
    servicesDiv.innerHTML = osSection + data.services.map(svc => createServiceCard(svc, data.scanMode)).join('');
}

function createServiceCard(service, scanMode = 'service') {
    // Only show CVEs for service and full scans
    const showCVEs = scanMode !== 'port' && scanMode !== 'os';
    const cveSection = showCVEs && service.cves && service.cves.length > 0 
        ? `
            <div class="cve-list">
                <h4>⚠️ Vulnerabilities Found</h4>
                ${service.cves.map(cve => `<span class="cve-item">${cve}</span>`).join('')}
            </div>
        ` 
        : showCVEs ? '<div class="no-cves">✓ No known vulnerabilities</div>' : '';

    const versionInfo = service.version 
        ? `
            <div class="info-item">
                <span class="info-label">Version</span>
                <span class="info-value">${service.version}</span>
            </div>
        ` 
        : '';

    return `
        <div class="service-card">
            <h3>Port ${service.port} - ${service.service}</h3>
            <div class="service-info">
                ${versionInfo}
                <div class="info-item">
                    <span class="info-label">State</span>
                    <span class="info-value">${service.state}</span>
                </div>
            </div>
            ${cveSection}
        </div>
    `;
}

function getRiskLevel(vulnerable, total) {
    if (vulnerable === 0) return 'Low';
    if (vulnerable < total * 0.3) return 'Medium';
    return 'High';
}

function downloadReport() {
    // Get the current scan data
    const summaryBox = document.getElementById('summaryBox');
    const target = summaryBox.querySelector('h2').textContent.replace('Scan Summary for ', '').replace('Network Scan Summary', 'network');
    
    // TODO: Replace with actual backend API call
    // Example for single host:
    // window.location.href = `/api/download-report/${target}`;
    
    // Example for multiple hosts:
    // window.location.href = '/api/download-report/network';
    
    // Temporary: Generate client-side report
    generateClientSideReport();
}

function generateClientSideReport() {
    const summaryBox = document.getElementById('summaryBox');
    const servicesDiv = document.getElementById('servicesResults');
    
    // Extract data from DOM
    let reportContent = '# Network Security Scan Report\n\n';
    reportContent += `**Scan Date:** ${new Date().toLocaleString()}\n\n`;
    reportContent += '---\n\n';
    
    // Extract summary
    const stats = summaryBox.querySelectorAll('.stat-item');
    stats.forEach(stat => {
        const label = stat.querySelector('.stat-label').textContent;
        const value = stat.querySelector('.stat-number').textContent;
        reportContent += `**${label}:** ${value}\n\n`;
    });
    
    reportContent += '---\n\n';
    
    // Extract OS info if available
    const osSection = servicesDiv.querySelector('.os-info-section');
    if (osSection) {
        reportContent += '## Operating System Detection\n\n';
        const osMatches = osSection.querySelectorAll('.os-match');
        osMatches.forEach(match => {
            const name = match.querySelector('.os-name').textContent;
            const accuracy = match.querySelector('.os-accuracy').textContent;
            reportContent += `- ${name} (${accuracy} accuracy)\n`;
        });
        reportContent += '\n---\n\n';
    }
    
    // Extract services
    const serviceCards = servicesDiv.querySelectorAll('.service-card');
    serviceCards.forEach(card => {
        const title = card.querySelector('h3').textContent;
        reportContent += `## ${title}\n\n`;
        
        const infoItems = card.querySelectorAll('.info-item');
        infoItems.forEach(item => {
            const label = item.querySelector('.info-label').textContent;
            const value = item.querySelector('.info-value').textContent;
            reportContent += `**${label}:** ${value}\n\n`;
        });
        
        // Add CVEs if present
        const cveList = card.querySelector('.cve-list');
        if (cveList) {
            reportContent += '**CVEs:** ';
            const cves = Array.from(card.querySelectorAll('.cve-item')).map(el => el.textContent);
            reportContent += cves.join(', ') + '\n\n';
        } else {
            const noCves = card.querySelector('.no-cves');
            if (noCves) {
                reportContent += '**CVEs:** None Found\n\n';
            }
        }
        
        reportContent += '---\n\n';
    });
    
    reportContent += `\n*Report generated on ${new Date().toLocaleString()}*\n`;
    
    // Create and download the file
    const blob = new Blob([reportContent], { type: 'text/markdown' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security_report_${new Date().getTime()}.md`;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    document.body.removeChild(a);
}

// API Integration Helper Function for Report Download
async function downloadReportFromBackend(reportId) {
    try {
        const response = await fetch(`/api/download-report/${reportId}`, {
            method: 'GET',
        });

        if (!response.ok) {
            throw new Error('Failed to download report');
        }

        // Get the blob from response
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `security_report_${reportId}.md`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
    } catch (error) {
        console.error('Error downloading report:', error);
        alert('Failed to download report. Please try again.');
    }
}

// API Integration Helper Functions
async function performScan(target, ports) {
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                target: target,
                ports: ports
            })
        });

        if (!response.ok) {
            throw new Error('Scan failed');
        }

        return await response.json();
    } catch (error) {
        console.error('Error performing scan:', error);
        alert('Scan failed. Please check your connection and try again.');
        document.getElementById('loadingDiv').classList.remove('active');
        document.getElementById('scanBtn').disabled = false;
        return null;
    }
}