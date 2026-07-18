# SSL Certificate Analyzer

Inspect TLS certificates on remote hosts for expiry, issuer details, and weak configuration checks.

## Features

- Fetch live TLS certificate from any host:port
- Show subject, issuer, validity dates, SANs
- Warn on expired or soon-to-expire certificates
- JSON export for reporting

## Installation

```bash
git clone https://github.com/ashifsiddiui0x01/ssl-certificate-analyzer.git
cd ssl-certificate-analyzer
pip install -r requirements.txt
```

## Usage

```bash
python ssl_analyzer.py github.com
python ssl_analyzer.py example.com --port 8443
python ssl_analyzer.py google.com --output cert.json
```

## Author

**Ashif Siddiqui** — [@ashifsiddiui0x01](https://github.com/ashifsiddiui0x01)

## License

MIT
