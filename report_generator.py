import nmap
import requests
from datetime import datetime
from rich.console import Console


class NetworkScanner:
    """network scanner """
    
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.console = Console()
    
    def ping_sweep(self, target):
        """Detect live hosts"""
        self.console.print(f"[cyan]Scanning for live hosts: {target}[/cyan]")
        self.nm.scan(hosts=target, arguments='-sn')
        
        live_hosts = [host for host in self.nm.all_hosts() if self.nm[host].state() == 'up']
        for host in live_hosts:
            self.console.print(f"[green]✓[/green] {host} is up")
        return live_hosts
    
    def port_scan(self, target, ports="1-1000"):
        """Scan ports on target"""
        self.console.print(f"[cyan]Scanning ports on {target}[/cyan]")
        self.nm.scan(target, ports, arguments='-Pn -T4')
        return self._get_services(target)
    
    def service_scan(self, target, ports="1-1000"):
        """Scan with service detection"""
        self.console.print(f"[cyan]Detecting services on {target}[/cyan]")
        self.nm.scan(target, ports, arguments='-Pn -sV')
        return self._get_services(target)
    
    def os_scan(self, target):
        """Perform OS fingerprinting"""
        self.console.print(f"[cyan]OS detection on {target}[/cyan]")
        try:
            self.nm.scan(target, arguments='-Pn -O')
            return self._get_os_info(target)
        except:
            self.console.print("[yellow]OS detection requires root privileges[/yellow]")
            return []
    
    def full_scan(self, target, ports="1-1000"):
        """Complete scan with all features"""
        self.console.print(f"[cyan]Full scan on {target}[/cyan]")
        self.nm.scan(target, ports, arguments='-Pn -sV -O -T4')
        
        results = {
            'services': self._get_services(target),
            'os': self._get_os_info(target)
        }
        return results
    
    def _get_services(self, host):
        """Extract service information"""
        services = []
        if host in self.nm.all_hosts():
            for proto in self.nm[host].all_protocols():
                for port in self.nm[host][proto].keys():
                    svc = self.nm[host][proto][port]
                    services.append({
                        'port': port,
                        'state': svc.get('state', ''),
                        'service': svc.get('name', ''),
                        'version': f"{svc.get('product', '')} {svc.get('version', '')}".strip()
                    })
        return services
    
    def _get_os_info(self, host):
        """Extract OS information"""
        os_info = []
        if host in self.nm.all_hosts() and 'osmatch' in self.nm[host]:
            for match in self.nm[host]['osmatch'][:3]:
                os_info.append({
                    'name': match.get('name', ''),
                    'accuracy': match.get('accuracy', '')
                })
        return os_info
    
    def display_services(self, services):
        """Display services in a simple list"""
        if not services:
            self.console.print("[yellow]No services found[/yellow]")
            return
        
        self.console.print("\n[bold]Services Detected:[/bold]")
        for svc in services:
            version = svc['version'] if svc['version'] else 'N/A'
            self.console.print(
                f"  [cyan]{svc['port']}[/cyan] | "
                f"[green]{svc['state']}[/green] | "
                f"[yellow]{svc['service']}[/yellow] | "
                f"[blue]{version}[/blue]"
            )
    
    def display_os(self, os_info):
        """Display OS information"""
        if not os_info:
            return
        
        self.console.print("\n[bold]OS Detection:[/bold]")
        for os in os_info:
            self.console.print(f"  • {os['name']} ({os['accuracy']}% accuracy)")


class CVEScanner:
    """CVE vulnerability lookup scanner"""
    
    def __init__(self):
        self.console = Console()
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    def search_cves(self, service_name, version, limit=5):
        """
        Search for CVEs related to a service
        
        Args:
            service_name: Name of the service (e.g., 'Apache', 'OpenSSH')
            version: Version of the service (e.g., '2.4.41')
            limit: Maximum number of CVEs to return
        
        Returns:
            List of CVE IDs
        """
        query = f"{service_name} {version}".strip().replace(" ", "%20")
        api_url = f"{self.base_url}?keywordSearch={query}"
        
        try:
            res = requests.get(api_url, timeout=10)
            res.raise_for_status()
            data = res.json()
            
            cves = []
            for item in data.get("vulnerabilities", [])[:limit]:
                cve_id = item["cve"]["id"]
                cves.append(cve_id)
            
            return cves
            
        except requests.exceptions.RequestException as e:
            self.console.print(f"[red]CVE Lookup failed:[/red] {e}")
            return []
    
    def get_cve_details(self, cve_id):
        """
        Get detailed information about a specific CVE
        
        Args:
            cve_id: CVE identifier (e.g., 'CVE-2021-44228')
        
        Returns:
            Dictionary with CVE details
        """
        api_url = f"{self.base_url}?cveId={cve_id}"
        
        try:
            res = requests.get(api_url, timeout=10)
            res.raise_for_status()
            data = res.json()
            
            if data.get("vulnerabilities"):
                cve_data = data["vulnerabilities"][0]["cve"]
                
                description = "N/A"
                if cve_data.get("descriptions"):
                    description = cve_data["descriptions"][0].get("value", "N/A")
                
                metrics = cve_data.get("metrics", {})
                cvss_score = "N/A"
                severity = "N/A"
                
                if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                    cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", "N/A")
                    severity = cvss_data.get("baseSeverity", "N/A")
                
                return {
                    "id": cve_id,
                    "description": description,
                    "cvss_score": cvss_score,
                    "severity": severity
                }
            
            return None
            
        except Exception as e:
            self.console.print(f"[red]Error fetching CVE details:[/red] {e}")
            return None
    
    def analyze_services(self, services):
        """
        Analyze a list of services and find CVEs
        
        Args:
            services: List of service dictionaries with 'service' and 'version' keys
        
        Returns:
            Dictionary mapping services to their CVEs
        """
        results = {}
        
        self.console.print("\n[bold cyan]Starting CVE Analysis...[/bold cyan]\n")
        
        for svc in services:
            service_name = svc.get('service', '')
            version = svc.get('version', '')
            port = svc.get('port', '')
            
            if not service_name:
                continue
            
            key = f"{service_name} {version}".strip()
            self.console.print(f"[yellow]Checking:[/yellow] {key} on port {port}")
            
            cves = self.search_cves(service_name, version)
            results[key] = cves
            
            if cves:
                self.console.print(f"  [red]Found {len(cves)} CVE(s):[/red]")
                for cve in cves:
                    self.console.print(f"    • {cve}")
            else:
                self.console.print("  [green]No CVEs found[/green]")
            
            self.console.print()
        
        return results
    
    def display_cve_details(self, cve_id):
        """Display detailed information about a CVE"""
        details = self.get_cve_details(cve_id)
        
        if not details:
            self.console.print(f"[red]Could not retrieve details for {cve_id}[/red]")
            return
        
        self.console.print(f"\n[bold cyan]{details['id']}[/bold cyan]")
        self.console.print(f"[bold]Severity:[/bold] [red]{details['severity']}[/red]")
        self.console.print(f"[bold]CVSS Score:[/bold] {details['cvss_score']}")
        self.console.print(f"\n[bold]Description:[/bold]")
        self.console.print(f"{details['description']}\n")


class ReportGenerator:
    """Generate markdown reports for scan results"""
    
    def __init__(self, filename="report.md"):
        self.filename = filename
        self.console = Console()
    
    def create_report(self, target):
        """Create a new report with header"""
        with open(self.filename, "w") as f:
            f.write(f"# Network Security Scan Report\n\n")
            f.write(f"**Target:** {target}\n\n")
            f.write(f"**Scan Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write("---\n\n")
        
        self.console.print(f"[green]Report created:[/green] {self.filename}")
    
    def append_service(self, service, cves=None, ai_analysis=None):
        """
        Append service information to the report
        
        Args:
            service: Dictionary with service info (port, service, version, state)
            cves: List of CVE IDs (optional)
            ai_analysis: AI-generated analysis text (optional)
        """
        with open(self.filename, "a") as f:
            # Service header
            service_name = service.get('service', 'Unknown')
            version = service.get('version', 'N/A')
            port = service.get('port', 'N/A')
            state = service.get('state', 'unknown')
            
            f.write(f"## Port {port} - {service_name}")
            if version:
                f.write(f" {version}")
            f.write(f"\n\n")
            
            f.write(f"**State:** {state}\n\n")
            
            # CVEs section
            f.write(f"**CVEs:** ")
            if cves and len(cves) > 0:
                f.write(", ".join(cves))
            else:
                f.write("None Found")
            f.write("\n\n")
            
            # AI Analysis section
            if ai_analysis:
                f.write(f"**AI Analysis:**\n\n{ai_analysis}\n\n")
            
            f.write("---\n\n")
        
        self.console.print(f"[cyan]Added to report:[/cyan] Port {port} - {service_name}")
    
    def append_os_info(self, os_info):
        """Append OS detection information to the report"""
        if not os_info:
            return
        
        with open(self.filename, "a") as f:
            f.write(f"## Operating System Detection\n\n")
            for os in os_info:
                f.write(f"- {os['name']} ({os['accuracy']}% accuracy)\n")
            f.write("\n---\n\n")
        
        self.console.print(f"[cyan]Added OS info to report[/cyan]")
    
    def append_summary(self, total_services, vulnerable_services):
        """Add summary section to the report"""
        with open(self.filename, "a") as f:
            f.write(f"## Summary\n\n")
            f.write(f"- **Total Services Scanned:** {total_services}\n")
            f.write(f"- **Services with CVEs:** {vulnerable_services}\n")
            f.write(f"- **Risk Level:** ")
            
            if vulnerable_services == 0:
                f.write("Low\n")
            elif vulnerable_services < total_services * 0.3:
                f.write("Medium\n")
            else:
                f.write("High\n")
            
            f.write(f"\n---\n\n")
        
        self.console.print(f"[green]Summary added to report[/green]")
    
    def finalize_report(self):
        """Add footer to the report"""
        with open(self.filename, "a") as f:
            f.write(f"\n*Report generated on {datetime.now().strftime('%Y-%m-%d at %H:%M:%S')}*\n")
        
        self.console.print(f"[bold green]Report completed:[/bold green] {self.filename}")


"""
def append_report_md(service,cves,ai_text):
    with open("report.md", "a") as f:
        f.write(f"""## Port{service['port']} - {service['product']} {service['version']})
                
#**CVEs**: {"None Found" if not cves else ",".join(cves)}

#**AI Analysis**:c{ai_text}

#---
""")
        
"""