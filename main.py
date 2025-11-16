from scanner import NetworkScanner, CVEScanner, ReportGenerator
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
import pyfiglet

# Initialize rich console
console = Console()

# Fancy ASCII Banner
def print_banner():
    ascii_banner = pyfiglet.figlet_format("SMCNVAS")
    console.print(f"[bold blue]{ascii_banner}[/bold blue]")

    banner_text = Text()
    banner_text.append("SMART COMPUTER NETWORK VULNERABILITY ASSESSMENT SYSTEM\n", style="bold magenta")
  
    console.print(Panel(banner_text, expand=False, border_style="bold green"))

def analyze_with_llm(port, service, version, state, cves):
    """Placeholder for LLM analysis - integrate your AI model here"""
    prompt = f"""
Analyze computer network service for vulnerabilities and provide remediations:

Port: {port}
Service: {service}
Version: {version}
State: {state}
CVEs: {', '.join(cves) if cves else 'None Found'}

Provide a brief security assessment and remediation recommendations.
"""
    # TODO: Replace with actual LLM API call
    # For now, return the prompt as placeholder
    analysis = f"Security analysis for {service} on port {port}.\n"
    if cves:
        analysis += f"Found {len(cves)} known vulnerabilities. Recommend updating to latest version.\n"
    else:
        analysis += "No known CVEs found. Continue monitoring for updates.\n"
    
    return analysis

# Main execution
def main():
    print_banner()

    # Initialize components
    scanner = NetworkScanner()
    cve_scanner = CVEScanner()
    report = ReportGenerator("report.md")

    # Ask user for scan type
    console.print("\n[bold cyan]Select Scan Type:[/bold cyan]")
    console.print("1. Single Host Scan")
    console.print("2. Network Range Scan (Live Host Detection)")
    
    scan_type = console.input("[bold yellow]Enter your choice (1/2): [/bold yellow]").strip()

    if scan_type == "2":
        # Network range scan
        network_range = console.input("[bold yellow]Enter network range (e.g., 192.168.1.0/24): [/bold yellow]")
        
        console.print(f"\n[*] Detecting live hosts on [cyan]{network_range}[/cyan]...\n", style="bold yellow")
        live_hosts = scanner.ping_sweep(network_range)
        
        if not live_hosts:
            console.print("[red]No live hosts found. Exiting...[/red]")
            return
        
        console.print(f"\n[bold green]Found {len(live_hosts)} live host(s):[/bold green]")
        for idx, host in enumerate(live_hosts, 1):
            console.print(f"  {idx}. {host}")
        
        # Ask user to select hosts to scan
        console.print("\n[bold cyan]Select hosts to scan:[/bold cyan]")
        console.print("1. Scan all hosts")
        console.print("2. Select specific hosts")
        
        selection = console.input("[bold yellow]Enter your choice (1/2): [/bold yellow]").strip()
        
        if selection == "2":
            indices = console.input("[bold yellow]Enter host numbers (comma-separated, e.g., 1,3,5): [/bold yellow]")
            try:
                selected_indices = [int(i.strip()) - 1 for i in indices.split(",")]
                targets = [live_hosts[i] for i in selected_indices if 0 <= i < len(live_hosts)]
            except:
                console.print("[red]Invalid selection. Scanning all hosts...[/red]")
                targets = live_hosts
        else:
            targets = live_hosts
    else:
        # Single host scan
        target_ip = console.input("[bold yellow]Enter target IP address: [/bold yellow]")
        targets = [target_ip]

    # Ask for custom port input
    custom_ports = None
    port_choice = console.input("[bold cyan]Do you want to specify ports? (y/n): [/bold cyan]").strip().lower()
    if port_choice == "y":
        ports_input = console.input("[bold cyan]Enter comma-separated ports (e.g., 21,22,80): [/bold cyan]")
        try:
            custom_ports = [int(p.strip()) for p in ports_input.split(",") if p.strip().isdigit()]
            port_range = ",".join(str(p) for p in custom_ports)
            console.print(f"[green]✔️ Custom ports selected:[/green] {custom_ports}")
        except:
            console.print("[red]Invalid input. Scanning default ports...[/red]")
            port_range = "1-1000"
    else:
        port_range = "1-1000"

    # Ask for scan mode
    console.print("\n[bold cyan]Select Scan Mode:[/bold cyan]")
    console.print("1. Port Scan Only")
    console.print("2. Service Detection (Port + Version)")
    console.print("3. OS Fingerprinting")
    console.print("4. Full Scan (Service + OS)")
    
    scan_mode = console.input("[bold yellow]Enter your choice (1-4): [/bold yellow]").strip()
    
    mode_map = {
        "1": "port",
        "2": "service",
        "3": "os",
        "4": "full"
    }
    
    selected_mode = mode_map.get(scan_mode, "full")
    
    if selected_mode == "os":
        console.print("[yellow]⚠️  OS fingerprinting requires root/administrator privileges[/yellow]")

    # Scan each target
    for target_ip in targets:
        console.print(f"\n{'='*60}")
        console.print(f"[*] Scanning target [cyan]{target_ip}[/cyan] with [yellow]{selected_mode}[/yellow] mode...\n", style="bold yellow")
        
        # Perform scan based on selected mode
        services = []
        os_info = []
        
        if selected_mode == "port":
            services = scanner.port_scan(target_ip, port_range)
        elif selected_mode == "service":
            services = scanner.service_scan(target_ip, port_range)
        elif selected_mode == "os":
            os_info = scanner.os_scan(target_ip)
            services = scanner._get_services(target_ip)
        elif selected_mode == "full":
            results = scanner.full_scan(target_ip, port_range)
            services = results['services']
            os_info = results['os']

        console.print(f"[+] Scan complete. Processing {len(services)} services...\n", style="bold green")

        # Create report
        report_filename = f"report_{target_ip.replace('.', '_')}.md"
        report = ReportGenerator(report_filename)
        report.create_report(target_ip)
        
        # Add OS info to report
        if os_info:
            report.append_os_info(os_info)
            scanner.display_os(os_info)

        vulnerable_count = 0

        for svc in services:
            port = svc["port"]
            service_name = svc["service"]
            version = svc["version"]
            state = svc["state"]

            console.print(f"\n[bold cyan]🔍 Port {port} - {service_name} {version}[/bold cyan]")

            # CVE Lookup
            cves = []
            if service_name and version:
                cves = cve_scanner.search_cves(service_name, version)
                if cves:
                    vulnerable_count += 1
                    console.print(f"CVEs Found: [yellow]{', '.join(cves)}[/yellow]")
                else:
                    console.print("[dim]No CVEs found[/dim]")

            # AI Analysis
            console.print("Sending to AI for analysis...")
            ai_text = analyze_with_llm(port, service_name, version, state, cves)
            console.print("✅ [green]AI analysis complete.[/green]")

            # Display AI result
            console.print(f"\n[bold magenta]AI Summary:[/bold magenta]\n{ai_text}\n")

            # Append to Markdown report
            report.append_service(svc, cves, ai_text)
            console.print(f"[blue]Report updated for port {port}[/blue]")

        # Add summary
        report.append_summary(len(services), vulnerable_count)
        report.finalize_report()

        console.print(f"\n✅ [bold green]Scan complete for {target_ip}. Report saved to [underline]{report_filename}[/underline][/bold green]")

    console.print("\n[bold green]All scans completed successfully![/bold green]")

if __name__ == "__main__":
    main()

"""
from scanner import scan_target
from cve_lookup import search_cves
from ai_analyzer import analyze_with_llm
from report_generator import append_report_md
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
import pyfiglet

# Initialize rich console
console = Console()

# Fancy ASCII Banner
def print_banner():
    ascii_banner = pyfiglet.figlet_format("SMCNVAS")
    console.print(f"[bold blue]{ascii_banner}[/bold blue]")

    banner_text = Text()
    banner_text.append("SMART COMPUTER NETWORK VULNERABILITY ASSESSMENT SYSTEM\n", style="bold magenta")
  
    console.print(Panel(banner_text, expand=False, border_style="bold green"))

# Main execution
def main():
    print_banner()

    # Reset the report file at the beginning
    with open("report.md", "w") as f:
        f.write("Network Vulnerability Report\n\n")

    # Ask user for target IP
    target_ip = console.input("[bold yellow]Enter target IP address: [/bold yellow]")

    # Ask for custom port input
    custom_ports = None
    port_choice = console.input("[bold cyan]Do you want to specify ports? (y/n): [/bold cyan]").strip().lower()
    if port_choice == "y":
        ports_input = console.input("[bold cyan]Enter comma-separated ports (e.g., 21,22,80): [/bold cyan]")
        try:
            custom_ports = [int(p.strip()) for p in ports_input.split(",") if p.strip().isdigit()]
            console.print(f"[green]✔️ Custom ports selected:[/green] {custom_ports}")
        except:
            console.print("[red]Invalid input. Scanning all ports...[/red]")

    console.print(f"\n[*] Scanning target [cyan]{target_ip}[/cyan]...\n", style="bold yellow")
    services = scan_target(target_ip, custom_ports)

    console.print(f"[+] Scan complete. Processing {len(services)} services...\n", style="bold green")

    for s in services:
        port = s["port"]
        product = s["product"]
        version = s["version"]

        console.print(f"\n[bold cyan]🔍 Port {port} - {product} {version}[/bold cyan]")

        # CVE Lookup
        cves = search_cves(product, version)
        if cves:
            console.print(f"CVEs Found: [yellow]{', '.join(cves)}[/yellow]")
        else:
            console.print(" [dim]No CVEs found[/dim]")

        # AI Analysis
        console.print(" Sending to local AI for analysis...")
        ai_text = analyze_with_llm(port, f"{product} {version}", cves)
        console.print("✅ [green]AI analysis complete.[/green]")

        # Display AI result
        console.print(f"\n[bold magenta] Summary:[/bold magenta]\n{ai_text}\n")

        # Append to Markdown report
        append_report_md(s, cves, ai_text)
        console.print(f"[blue] Report updated for port {port}[/blue]")

    console.print("\n✅ [bold green]Scan complete. Report saved to [underline]report.md[/underline][/bold green]")

if __name__ == "__main__":
    main()
    """