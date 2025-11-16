import nmap
from rich.console import Console


class NetworkScanner:
    """Simple network scanner with OOP structure"""
    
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
"""
import nmap
from rich.console import Console

def scan_target(target_ip,custom_ports = None):
    nm = nmap.PortScanner()
    console = Console()

    port_range = ",".join(str(p) for p in custom_ports) if custom_ports else "1-65535"
        
    try:
        console.print(f"[DEBUG] Scanning {target_ip} on ports: [bold]{port_range}[/bold] with -Pn -sV...",style = "dim")
        nm.scan(target_ip, arguments = f"-Pn -sV {port_range}")
    except Exception as e:
        console.print(f"[red]Scan Failed:[/red] {e}")
        return []

    services = []
    if target_ip not in nm.all_hosts():
        console.print("[red]No results found for the target IP.[/red]")
        return[]

    for proto in nm[target_ip].all_protocols():
        ports = nm[target_ip][proto].keys()
        for port in ports:
            service = nm[target_ip][proto][port]
            services.append({
                "port": port,
                "name": service.get("name", ""),
                "product": service.get("product", ""),
                "version": service.get("version", ""),
                "extrainfo": service.get("extrainfo", "")
            })

    console.print("[DEBUG] Scan finished.\n", style ="dim")
    return services


    """