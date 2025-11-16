import requests
from rich.console import Console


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


"""
import requests

def search_cves(service_name, version):
    query = f"{service_name} {version}".strip().replace(" ", "%20")
    api_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={query}"

    try:
        res = requests.get(api_url, timeout=10)
        data = res.json()
        cves = [item["cve"]["id"] for item in data.get("vulnerabilities", [])[:5]]
        return cves

    except Exception as e:
        print(f"Error occurred: {e}")
        return []
        print("[ERROR] CVE Lookup failed:",e)
        return []
        
"""