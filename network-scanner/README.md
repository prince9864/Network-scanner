# Network Scanner

A multithreaded TCP port scanner with banner-based service detection,
basic risk flags and HTML/JSON reports. Standard library only.

## Legal warning
Scan only your own machine, your own lab or VMs, or targets that allow it
(such as scanme.nmap.org or TryHackMe machines). Never scan other people's
networks without permission.

## Requirements
Python 3.9 or newer. Nothing to install.

## Usage
    python scanner.py 127.0.0.1
    python scanner.py 192.168.1.10 -p 1-1024 --report
    python scanner.py 192.168.1.10 -p 21,22,80 -t 50 --timeout 2

Public targets other than scanme.nmap.org need `--authorized`.

## Tests
    python -m unittest discover -s tests -t .

## Limitations
- TCP connect scan over IPv4 only
- HTTPS banners are not read (needs a TLS handshake)
- Risk flags are simple pattern matches, not a vulnerability assessment
## Features
- Multithreaded TCP port scanning
- Banner grabbing and service detection
- Flags for risky or outdated services
- HTML and JSON report export

## Installation
```
git clone https://github.com/prince9864/Network-scanner.git
cd Network-scanner
```

## Screenshot
