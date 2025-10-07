#!/usr/bin/env python3
"""
Kali Linux MCP Server
Provides security testing tools through a containerized Kali Linux environment
"""

import asyncio
import json
import logging
from typing import Any
from fastmcp import FastMCP
import subprocess

# Configure logging to stderr (required for MCP)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Initialize FastMCP server
mcp = FastMCP(
    name="kali-security-tools",
    instructions="""
    This MCP server provides access to Kali Linux security testing tools.
    It runs commands in an isolated Kali Linux container for safe penetration testing.
    
    Available tools include:
    - nmap: Network discovery and security auditing
    - nikto: Web server scanner
    - sqlmap: SQL injection testing
    - whatweb: Web technology fingerprinting
    - dirbuster: Directory/file enumeration
    
    IMPORTANT: Only use these tools on systems you own or have explicit permission to test.
    """
)

# Kali container configuration
KALI_IMAGE = "kalilinux/kali-rolling"
KALI_CONTAINER_NAME = "kali-mcp-instance"


def ensure_kali_container() -> str:
    """Ensure Kali container is running and return container ID"""
    try:
        # Check if container already exists and is running
        result = subprocess.run(
            ["docker", "ps", "-q", "-f", f"name={KALI_CONTAINER_NAME}"],
            capture_output=True,
            text=True
        )
        
        if result.stdout.strip():
            logger.info(f"Kali container {KALI_CONTAINER_NAME} is already running")
            return result.stdout.strip()
        
        # Check if container exists but is stopped
        result = subprocess.run(
            ["docker", "ps", "-a", "-q", "-f", f"name={KALI_CONTAINER_NAME}"],
            capture_output=True,
            text=True
        )
        
        if result.stdout.strip():
            logger.info(f"Starting existing container {KALI_CONTAINER_NAME}")
            subprocess.run(["docker", "start", KALI_CONTAINER_NAME], check=True)
            return result.stdout.strip()
        
        # Create new container
        logger.info(f"Creating new Kali container {KALI_CONTAINER_NAME}")
        result = subprocess.run([
            "docker", "run", "-d",
            "--name", KALI_CONTAINER_NAME,
            "--cap-add", "NET_ADMIN",
            "--cap-add", "NET_RAW",
            KALI_IMAGE,
            "tail", "-f", "/dev/null"
        ], capture_output=True, text=True, check=True)
        
        container_id = result.stdout.strip()
        
        # Install essential tools
        logger.info("Installing Kali Linux headless tools...")
        subprocess.run([
            "docker", "exec", container_id,
            "bash", "-c",
            "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y kali-linux-headless"
        ], check=True)
        
        logger.info("Kali container setup complete")
        return container_id
        
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to setup Kali container: {e}")
        raise


def run_in_kali(command: list[str], timeout: int = 300) -> dict[str, Any]:
    """Execute a command in the Kali container"""
    try:
        container_id = ensure_kali_container()
        
        logger.info(f"Executing in Kali: {' '.join(command)}")
        
        # Execute command in container
        result = subprocess.run(
            ["docker", "exec", container_id] + command,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        
        return {
            "success": result.returncode == 0,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "return_code": result.returncode
        }
        
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "error": f"Command timed out after {timeout} seconds"
        }
    except Exception as e:
        logger.error(f"Error executing command: {e}")
        return {
            "success": False,
            "error": str(e)
        }


@mcp.tool()
def nmap_scan(
    target: str,
    scan_type: str = "basic",
    ports: str = ""
) -> str:
    """
    Perform network scanning with nmap.
    
    Args:
        target: Target IP address or hostname (e.g., '192.168.1.1' or 'example.com')
        scan_type: Type of scan - 'basic', 'quick', 'full', 'version', 'os'
        ports: Specific ports to scan (e.g., '22,80,443' or '1-1000'). Leave empty for default.
    
    Returns:
        Scan results from nmap
    
    IMPORTANT: Only scan systems you own or have permission to test!
    """
    
    # Build nmap command based on scan type
    scan_commands = {
        "basic": ["nmap", "-sn", target],  # Ping scan
        "quick": ["nmap", "-T4", "-F", target],  # Fast scan
        "full": ["nmap", "-p-", target],  # All ports
        "version": ["nmap", "-sV", target],  # Service version detection
        "os": ["nmap", "-O", target]  # OS detection
    }
    
    command = scan_commands.get(scan_type, ["nmap", target])
    
    # Add custom ports if specified
    if ports and scan_type not in ["basic"]:
        command = ["nmap", "-p", ports, target]
    
    result = run_in_kali(command, timeout=600)
    
    if result["success"]:
        return f"✅ Nmap scan completed:\n\n{result['stdout']}"
    else:
        return f"❌ Nmap scan failed:\n{result.get('error') or result['stderr']}"


@mcp.tool()
def nikto_scan(target: str, port: int = 80, ssl: bool = False) -> str:
    """
    Scan web server with Nikto vulnerability scanner.
    
    Args:
        target: Target hostname or IP address
        port: Port number (default: 80)
        ssl: Use SSL/TLS (default: False)
    
    Returns:
        Nikto scan results
    
    IMPORTANT: Only scan web servers you own or have permission to test!
    """
    
    command = ["nikto", "-h", target, "-p", str(port)]
    if ssl:
        command.append("-ssl")
    
    result = run_in_kali(command, timeout=900)
    
    if result["success"]:
        return f"✅ Nikto scan completed:\n\n{result['stdout']}"
    else:
        return f"❌ Nikto scan failed:\n{result.get('error') or result['stderr']}"


@mcp.tool()
def whatweb_scan(target: str, aggression: int = 1) -> str:
    """
    Identify web technologies with WhatWeb.
    
    Args:
        target: Target URL (e.g., 'http://example.com')
        aggression: Scan aggression level 1-4 (default: 1, passive)
    
    Returns:
        Web technology fingerprinting results
    """
    
    command = ["whatweb", f"--aggression={aggression}", target]
    result = run_in_kali(command, timeout=300)
    
    if result["success"]:
        return f"✅ WhatWeb scan completed:\n\n{result['stdout']}"
    else:
        return f"❌ WhatWeb scan failed:\n{result.get('error') or result['stderr']}"


@mcp.tool()
def run_custom_command(command: str, timeout: int = 300) -> str:
    """
    Run a custom command in the Kali Linux container.
    
    Args:
        command: Shell command to execute (e.g., 'ls -la /tmp')
        timeout: Command timeout in seconds (default: 300)
    
    Returns:
        Command output
    
    WARNING: Be careful with this tool - it executes arbitrary commands!
    """
    
    result = run_in_kali(["bash", "-c", command], timeout=timeout)
    
    if result["success"]:
        return f"✅ Command executed:\n\n{result['stdout']}"
    else:
        return f"❌ Command failed:\n{result.get('error') or result['stderr']}"


@mcp.tool()
def cleanup_kali_container() -> str:
    """
    Stop and remove the Kali Linux container.
    
    Returns:
        Cleanup status
    """
    
    try:
        subprocess.run(
            ["docker", "stop", KALI_CONTAINER_NAME],
            capture_output=True,
            check=True
        )
        subprocess.run(
            ["docker", "rm", KALI_CONTAINER_NAME],
            capture_output=True,
            check=True
        )
        return f"✅ Kali container {KALI_CONTAINER_NAME} stopped and removed"
    except subprocess.CalledProcessError as e:
        return f"❌ Failed to cleanup container: {e}"


if __name__ == "__main__":
    # Run the MCP server
    mcp.run(transport="stdio")