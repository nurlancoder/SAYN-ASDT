# SAYN

**Subdomain Analysis & discovery Yielding Network intelligence.** An asynchronous command-line tool that finds the subdomains of a domain and checks what is running on them.

> For authorised testing only. Scan domains you own or have written permission to test.

## Features

**Discovery**

- Certificate Transparency logs through crt.sh
- DNS brute force with your own wordlist
- DNS zone transfer (AXFR) attempts

**Analysis**

- HTTP and HTTPS probing with status codes
- Basic technology fingerprinting from headers and page content
- Port check: 80, 443, 3000, 5000, 8000, 8080, 8443, 8888
- Possible subdomain takeover, based on records that point to AWS S3, GitHub Pages, Heroku, Azure, Shopify, Tumblr or WordPress.com

**Output**

- Terminal, TXT, JSON, CSV or an HTML report

## Installation

Requires Python 3.8+.

```bash
git clone https://github.com/nurlancoder/SAYN-ASDT.git
cd SAYN-ASDT
pip install -r requirements.txt
python3 sayn.py --help
```

## Usage

```bash
# Certificate Transparency lookup
python3 sayn.py -u example.com

# Add DNS brute force and save the result
python3 sayn.py -u example.com -w wordlist.txt -o results.txt

# Every check, with an HTML report
python3 sayn.py -u example.com -w wordlist.txt --full-scan -o report.html --format html

# Only hosts that contain "api", as CSV
python3 sayn.py -u example.com --probe --filter api -o api.csv --format csv

# Slower scan through a specific DNS server
python3 sayn.py -u example.com --dns-server 1.1.1.1 --concurrency 10 --delay 500
```

## Options

| Option | Description | Default |
|---|---|---|
| `-u`, `--url` | Target domain (required) | |
| `-w`, `--wordlist` | Wordlist for brute force | |
| `--crt-only` | Skip brute force | |
| `--brute-only` | Skip crt.sh (needs `--wordlist`) | |
| `--axfr` | Attempt a zone transfer | |
| `--probe`, `--tech` | HTTP/HTTPS probing and technology detection | |
| `--ports` | Check common ports | |
| `--takeover` | Check for possible takeovers | |
| `--full-scan` | Turn on all of the checks above | |
| `--concurrency` | Maximum parallel DNS lookups | `50` |
| `--timeout` | HTTP timeout in seconds | `5` |
| `--retries` | DNS retries | `2` |
| `--delay` | Delay before each DNS lookup, in ms | `0` |
| `--dns-server` | Custom DNS server IP | |
| `--user-agent` | Custom User-Agent header | |
| `--filter`, `--exclude` | Keep or drop subdomains containing this text | |
| `--alive-only` | Leave out subdomains that do not resolve | |
| `-o`, `--output` | Save results to a file | |
| `--format` | `txt`, `json`, `csv` or `html` | `txt` |
| `--verbose`, `--quiet`, `--no-color` | Terminal output | |

`--proxy`, `--recursive` and `--ssl` are accepted but not implemented yet, so they currently have no effect.

## Limitations

- Takeover and technology results are pattern matches. Verify them by hand before reporting anything.
- crt.sh is a public service and can be slow or unavailable.

## Author

Nurlan Məmmədli: [GitHub](https://github.com/nurlancoder) · [LinkedIn](https://www.linkedin.com/in/nurlan-mammadli-b6a55b308/) · nurlanmammadli2@gmail.com

## License

MIT. See [LICENSE](LICENSE).
