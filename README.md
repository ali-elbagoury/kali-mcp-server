# KALI-MCP-SERVER

This repo will provide you with a comprehensive step-by-step guide to build a custom Kali Linux MCP server. This setup will let you use Claude Desktop to perform security testing through a containerized Kali environment.

## **Security & Ethical Considerations** ⚠️

**Before we begin:** This setup is intended for:
- **Authorized penetration testing only**
- Testing on systems you own or have explicit permission to test
- Educational/research purposes in controlled environments
- Never use this for unauthorized access or malicious purposes

---

## **Step 1: Prerequisites & Environment Setup**

### **System Requirements:**
- **macOS** (your current setup)
- **Docker Desktop 4.40+** (for macOS)
- **Python 3.10+**
- **Git**

### **1.1 Install & Configure Docker Desktop**

```bash
# Install Docker Desktop from:
# https://docs.docker.com/desktop/install/mac-install/

# After installation, enable MCP Toolkit:
# Open Docker Desktop → Settings → Beta Features
# ✅ Enable "Docker MCP Toolkit"
# Click Apply & Restart
```

### **1.2 Verify Docker MCP CLI**

```bash
# Check if docker mcp command is available
docker mcp --version

# Initialize the Docker MCP Catalog
docker mcp catalog init

# View available servers
docker mcp catalog show docker-mcp
```

---

## **Step 2: Create the Kali Linux MCP Server**

### **2.1 Project Structure**

```bash
# Create project directory
mkdir -p ~/kali-mcp-server
cd ~/kali-mcp-server

# Create the following structure:
# kali-mcp-server/
# ├── server.py           # Main MCP server
# ├── Dockerfile          # Container definition
# ├── requirements.txt    # Python dependencies
# ├── server.yaml         # MCP server metadata
# └── tools.json          # Tool definitions
```

### **2.2 Create `requirements.txt`**

```text
mcp>=1.2.0
fastmcp>=0.5.0
```

### **2.3 Create `server.py` - The MCP Server**

```python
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
```

### **2.4 Create `Dockerfile`**

```dockerfile
FROM python:3.11-slim

# Install Docker CLI (to manage Kali container from within)
RUN apt-get update && \
    apt-get install -y \
    docker.io \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy server code
COPY server.py .

# Make server executable
RUN chmod +x server.py

# Set entrypoint
ENTRYPOINT ["python", "/app/server.py"]
```

### **2.5 Create `server.yaml` - MCP Metadata**

```yaml
version: 1
description: "Kali Linux security testing tools MCP server"
repository: "https://github.com/yourusername/kali-mcp-server"
readme: |
  # Kali Linux MCP Server
  
  Provides access to Kali Linux penetration testing tools through Claude Desktop.
  
  ## Tools Available:
  - **nmap_scan**: Network discovery and port scanning
  - **nikto_scan**: Web server vulnerability scanning
  - **whatweb_scan**: Web technology fingerprinting
  - **run_custom_command**: Execute custom Kali Linux commands
  - **cleanup_kali_container**: Remove Kali container when done
  
  ## Security Notice:
  This server is designed for authorized security testing only. Always ensure you have 
  explicit permission before scanning or testing any systems.
  
  ## Requirements:
  - Docker engine running on host
  - Access to docker.sock
  
  The server automatically pulls and manages a Kali Linux container with security tools installed.

image:
  dockerfile: Dockerfile
  build:
    context: "."

command:
  transport: stdio

volumes:
  - /var/run/docker.sock:/var/run/docker.sock:rw

capabilities:
  - NET_ADMIN
  - NET_RAW
```

### **2.6 Create `tools.json` - Tool Definitions**

```json
{
  "tools": [
    {
      "name": "nmap_scan",
      "description": "Perform network scanning with nmap",
      "inputSchema": {
        "type": "object",
        "properties": {
          "target": {
            "type": "string",
            "description": "Target IP address or hostname"
          },
          "scan_type": {
            "type": "string",
            "enum": ["basic", "quick", "full", "version", "os"],
            "description": "Type of scan to perform"
          },
          "ports": {
            "type": "string",
            "description": "Specific ports to scan (optional)"
          }
        },
        "required": ["target"]
      }
    },
    {
      "name": "nikto_scan",
      "description": "Scan web server with Nikto vulnerability scanner",
      "inputSchema": {
        "type": "object",
        "properties": {
          "target": {
            "type": "string",
            "description": "Target hostname or IP"
          },
          "port": {
            "type": "integer",
            "description": "Port number"
          },
          "ssl": {
            "type": "boolean",
            "description": "Use SSL/TLS"
          }
        },
        "required": ["target"]
      }
    },
    {
      "name": "whatweb_scan",
      "description": "Identify web technologies with WhatWeb",
      "inputSchema": {
        "type": "object",
        "properties": {
          "target": {
            "type": "string",
            "description": "Target URL"
          },
          "aggression": {
            "type": "integer",
            "description": "Scan aggression level 1-4"
          }
        },
        "required": ["target"]
      }
    },
    {
      "name": "run_custom_command",
      "description": "Run a custom command in Kali Linux",
      "inputSchema": {
        "type": "object",
        "properties": {
          "command": {
            "type": "string",
            "description": "Shell command to execute"
          },
          "timeout": {
            "type": "integer",
            "description": "Command timeout in seconds"
          }
        },
        "required": ["command"]
      }
    },
    {
      "name": "cleanup_kali_container",
      "description": "Stop and remove the Kali container",
      "inputSchema": {
        "type": "object",
        "properties": {}
      }
    }
  ]
}
```

---

## **Step 3: Build and Add to Local Catalog**

### **3.1 Build the Docker Image**

```bash
cd ~/kali-mcp-server

# Build the image
docker build -t kali-mcp-server:latest .
```

### **3.2 Test the Server Locally (Optional)**

```bash
# Test running the server
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  kali-mcp-server:latest
```

### **3.3 Create Local Catalog Entry**

```bash
# Create a local catalog directory
mkdir -p ~/.docker/mcp-catalogs/local

# Create catalog file
cat > ~/.docker/mcp-catalogs/local/kali-catalog.yaml << 'EOF'
version: 2
name: local-security-tools
displayName: Local Security Tools Catalog
registry:
  kali-security-tools:
    description: "Kali Linux penetration testing tools"
    image: "kali-mcp-server:latest"
    transport: stdio
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    capabilities:
      - NET_ADMIN
      - NET_RAW
    tags:
      - security
      - pentesting
      - kali
    readme: |
      # Kali Linux MCP Server
      
      Provides security testing tools from Kali Linux.
      Only use on systems you own or have permission to test!
EOF

# Import the catalog
docker mcp catalog import ~/.docker/mcp-catalogs/local/kali-catalog.yaml
```

### **3.4 Verify the Server is Available**

```bash
# List available catalogs
docker mcp catalog ls

# Show servers in your local catalog
docker mcp catalog show local-security-tools

# Enable the server
docker mcp server enable kali-security-tools
```

---

## **Step 4: Connect to Claude Desktop**

### **4.1 Configure Claude Desktop**

The Docker MCP Toolkit should automatically configure Claude Desktop, but you can verify:

```bash
# Open Claude Desktop configuration
open ~/Library/Application\ Support/Claude/claude_desktop_config.json
```

The configuration should include:

```json
{
  "mcpServers": {
    "MCP_DOCKER": {
      "command": "docker",
      "args": [
        "mcp",
        "gateway",
        "run"
      ],
      "type": "stdio"
    }
  }
}
```

### **4.2 Enable in Docker Desktop**

1. Open **Docker Desktop**
2. Go to **Extensions** → **MCP Toolkit**
3. In the **Servers** tab, you should see **kali-security-tools**
4. Toggle it **ON**
5. Click **Save**

### **4.3 Connect Claude Desktop**

1. Open **Docker Desktop** → **MCP Toolkit** → **Clients** tab
2. Find **Claude Desktop** and click **Connect**
3. **Restart Claude Desktop**

---

## **Step 5: Deploy a Vulnerable Test Container**

### **5.1 Set Up DVWA (Damn Vulnerable Web Application)**

```bash
# Run DVWA - a deliberately vulnerable web app for testing
docker run -d \
  --name dvwa-test \
  -p 8080:80 \
  vulnerables/web-dvwa

# Wait a few seconds for it to start
sleep 10

# Get the container IP
docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' dvwa-test

# Access it at http://localhost:8080
# Default credentials: admin / password
```

### **5.2 Alternative: WebGoat**

```bash
# Another option: WebGoat (OWASP training app)
docker run -d \
  --name webgoat-test \
  -p 8081:8080 \
  -p 9090:9090 \
  webgoat/webgoat

# Access at http://localhost:8081/WebGoat
```

---

## **Step 6: Test the Setup with Claude Desktop**

### **6.1 Open Claude Desktop and Test**

Try these prompts in Claude:

```
"Use the Kali security tools to perform a basic nmap scan on localhost"
```

```
"Scan the web server at http://localhost:8080 with whatweb to identify technologies"
```

```
"Run a quick nmap scan on localhost port 8080 to see what services are running"
```

```
"Use nikto to scan the web application at http://localhost:8080"
```

### **6.2 View Real-Time Logs**

```bash
# Monitor Kali container logs
docker logs -f kali-mcp-instance

# Monitor MCP server logs
docker logs -f $(docker ps -q -f ancestor=kali-mcp-server:latest)
```

---

## **Step 7: Advanced Usage & Cleanup**

### **7.1 Custom Commands**

In Claude Desktop:

```
"Use run_custom_command to check what Kali tools are installed: 
dpkg -l | grep kali"
```

```
"Use nmap to perform a version scan on localhost ports 80,443,8080"
```

### **7.2 Cleanup When Done**

```bash
# Stop and remove vulnerable containers
docker stop dvwa-test webgoat-test
docker rm dvwa-test webgoat-test

# Cleanup Kali container via Claude
# In Claude Desktop: "Use cleanup_kali_container to stop and remove the Kali instance"

# Or manually:
docker stop kali-mcp-instance
docker rm kali-mcp-instance

# Disable the MCP server in Docker Desktop if needed
docker mcp server disable kali-security-tools
```

---

## **Troubleshooting**

### **Issue: Server not showing in Claude Desktop**

```bash
# Restart Docker Desktop MCP Gateway
docker mcp gateway run --port 8811 --transport sse

# Check server status
docker mcp server ls

# View logs
tail -f ~/Library/Logs/Claude/mcp*.log
```

### **Issue: Permission denied accessing Docker socket**

```bash
# Ensure Docker socket has proper permissions
ls -la /var/run/docker.sock

# Your user should be in docker group
groups | grep docker
```

### **Issue: Kali tools not found**

The first time you run a tool, it installs the Kali headless tools package. This takes a few minutes. Check container logs:

```bash
docker logs kali-mcp-instance
```

---

## **Security Best Practices**

1. **Isolation**: The Kali container is isolated from your host system
2. **No Persistence**: Scan results aren't saved by default (you can add volume mounts if needed)
3. **Authorized Testing Only**: Only test systems you own or have written permission to test
4. **Network Segmentation**: Consider running vulnerable containers on an isolated network
5. **Logging**: All activities are logged in container logs for audit trails
6. **Cleanup**: Always remove vulnerable containers when testing is complete

---

## **Next Steps & Enhancements**

### **Add More Tools:**

Edit `server.py` to add more Kali tools:
- `sqlmap` for SQL injection testing
- `dirbuster` for directory brute-forcing  
- `metasploit` for exploitation frameworks
- `burpsuite` proxy tools
- `john` password cracking

### **Submit to Docker MCP Catalog:**

Once you're happy with your server, you can submit it to the official catalog:

```bash
# Fork the registry
git clone https://github.com/docker/mcp-registry.git
cd mcp-registry

# Add your server metadata
# Follow: https://github.com/docker/mcp-registry/blob/main/CONTRIBUTING.md

# Submit PR
```

### **Add Reporting:**

Enhance the server to generate PDF reports or save results to files that Claude can read and summarize.

---

This setup gives you a powerful, isolated, and Claude-accessible penetration testing environment! The MCP architecture ensures that all security tools run in isolated containers with proper capabilities, while Claude can intelligently orchestrate complex security testing workflows.

**Remember: With great power comes great responsibility. Always practice ethical hacking! 🔐**