import subprocess
from typing import Iterable, Optional


def analyze_with_llm(port: int, service_version: str, cves: Optional[Iterable[str]] = None) -> str:
    """Call a local LLM (via `ollama run`) to analyze a service.

    Args:
        port: TCP/UDP port number where the service was found.
        service_version: Combined service and version string (e.g. "nginx 1.18").
        cves: Optional iterable of CVE identifiers.

    Returns:
        LLM response as plain text, or an error message starting with "[ERROR]".
    """

    cves_list = list(cves) if cves else []
    prompt = f"""
Analyze computer network service for vulnerabilities and provide remediations.

Port: {port}
Service: {service_version}
CVEs: {', '.join(cves_list) if cves_list else 'None Found'}

Please perform the following tasks:
1) Summarize each CVE with severity and a short description.
2) Provide clear, actionable remediation steps for the service.
3) Rate the overall risk level for this service: LOW, MEDIUM, HIGH, or CRITICAL.

Return a concise plaintext summary.
"""

    try:
        process = subprocess.Popen(
            ["ollama", "run", "llam3"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        stdout, stderr = process.communicate(prompt)
        if process.returncode != 0:
            return f"[ERROR] AI tool failed (exit {process.returncode}): {stderr.strip()}"

        return stdout.strip()

    except Exception as e:
        return f"[ERROR] AI analysis failed: {e}"


