# NetViz# NetViz

NetViz is a command-line network topology visualization and security analysis tool. It provides real-time network scanning, visualization, and security assessment directly in your terminal.

## Features

- **Network Scanning**: Scan networks and hosts to discover active devices and open ports
- **Security Analysis**: Automatic vulnerability assessment and risk evaluation
- **Real-time Monitoring**: Live network activity monitoring with alerts
- **Visualization**: ASCII/UNICODE network topology graphs in terminal
- **Snapshot Comparison**: Track network changes over time with diff functionality
- **Multiple Export Formats**: JSON, DOT (Graphviz), CSV, and plain text

## Installation

### Prerequisites

- Python 3.10 or higher
- nmap (for network scanning functionality)

### Install from Source

```bash
# Clone the repository
git clone https://github.com/C0dwiz/NetViz.git
cd NetViz

# Install in development mode
pip install -e .

# Or install with development dependencies
pip install -e ".[dev]"
```

### Install nmap

**Linux (Ubuntu/Debian):**
```bash
sudo apt-get update
sudo apt-get install nmap
```

**Linux (Fedora/RHEL):**
```bash
sudo dnf install nmap
```

**macOS:**
```bash
brew install nmap
```

**Windows:**
Download from [nmap.org](https://nmap.org/download.html)

## Quick Start

```bash
# Scan a local network
netviz scan 192.168.1.0/24

# Scan with detailed output
netviz scan 192.168.1.0/24 -v

# Analyze a specific host
netviz analyze 192.168.1.10 -p 1-1000

# Monitor network activity
netviz monitor --interval 5

# Create a snapshot of current network state
netviz snapshot 192.168.1.0/24 -o baseline.json

# Compare two network states
netviz diff baseline.json current.json
```

## Usage Examples

### Basic Network Scan

```bash
# Scan a single host
netviz scan 192.168.1.1

# Scan a network range
netviz scan 192.168.1.1-100

# Scan with specific ports
netviz scan 10.0.0.0/24 -p 22,80,443,3389

# Save results to JSON
netviz scan 192.168.1.0/24 -o scan_results.json --format json
```

### Security Analysis

```bash
# Analyze a host for security risks
netviz analyze 192.168.1.10

# Analyze with specific port range
netviz analyze 192.168.1.10 -p 20-1000

# The tool will:
# 1. Identify open ports and services
# 2. Check for known vulnerabilities
# 3. Assess risk levels (Low, Medium, High, Critical)
# 4. Provide remediation recommendations
```

### Network Monitoring

```bash
# Monitor network in real-time (5-second intervals)
netviz monitor -i 5

# The monitor shows:
# - Active connections
# - Suspicious activities (bruteforce, port scans)
# - Service vulnerabilities
# - Live network traffic
```

### Network State Management

```bash
# Create a baseline snapshot
netviz snapshot 192.168.1.0/24 -o baseline.json

# After changes, create another snapshot
netviz snapshot 192.168.1.0/24 -o current.json

# Compare to see what changed
netviz diff baseline.json current.json

# Output shows:
# + Added hosts/services
# - Removed hosts/services
# ! Changed configurations
```

## Command Reference

### `netviz scan [target]`

Scan a network or host.

**Arguments:**
- `target`: IP address, CIDR notation, or IP range (e.g., 192.168.1.1, 192.168.1.0/24, 192.168.1.1-100)

**Options:**
- `-p, --ports`: Port range to scan (default: 22-443)
- `-o, --output`: Save results to file
- `-v, --verbose`: Detailed output
- `--format`: Output format (json, dot, text) (default: text)

### `netviz analyze [host]`

Analyze security of a specific host.

**Arguments:**
- `host`: IP address or hostname to analyze

**Options:**
- `-p, --ports`: Port range to scan (default: 1-1000)

### `netviz monitor`

Monitor network activity in real-time.

**Options:**
- `-i, --interval`: Update interval in seconds (default: 5)

### `netviz snapshot [target]`

Create a snapshot of current network state.

**Arguments:**
- `target`: Network or host to snapshot

**Options:**
- `-o, --output`: Output file (required)

### `netviz diff [baseline] [current]`

Compare two network scans.

**Arguments:**
- `baseline`: Baseline snapshot file
- `current`: Current snapshot file

## Output Formats

### Text Output (Default)
```bash
netviz scan 192.168.1.0/24
```

### JSON Output
```bash
netviz scan 192.168.1.0/24 --format json -o scan.json
```

### DOT Format (Graphviz)
```bash
netviz scan 192.168.1.0/24 --format dot -o network.dot
dot -Tpng network.dot -o network.png
```

## Development

### Setup Development Environment

```bash
# Clone and install
git clone https://github.com/C0dwiz/NetViz.git
cd NetViz
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

### Running Tests

```bash
# Run all tests
pytest tests/

# Run with coverage
pytest --cov=src tests/

# Run specific test file
pytest tests/test_scanner.py -v
```

### Code Quality

```bash
# Format code
black src/ tests/

# Lint code
ruff check src/

# Type checking
mypy src/
```

## Security Considerations

NetViz is designed for legitimate network administration and security auditing. Please use it responsibly:

1. **Authorization**: Only scan networks you own or have explicit permission to test
2. **Legal Compliance**: Ensure compliance with local laws and regulations
3. **Rate Limiting**: Use appropriate scan timing to avoid network disruption
4. **Sensitive Data**: Be mindful of potentially exposing sensitive information in scan results

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Contributing

Contributions are welcome! Please see CONTRIBUTING.md for guidelines.

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## Support

- **Issues**: Report bugs or request features on GitHub Issues
- **Documentation**: See the docs/ directory for detailed documentation
- **Community**: Join the discussion on our community forum

## Acknowledgments

- Built with Python and nmap
- Inspired by network administration tools and security frameworks
- Thanks to all contributors and users

---

**Disclaimer**: NetViz is a tool for network administrators and security professionals. Use it only on networks you own or have permission to test. The authors are not responsible for any misuse or damage caused by this tool.