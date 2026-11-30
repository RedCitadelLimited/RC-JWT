# RC-JWT

A lightweight Python utility for JWT security assessments, supporting standard JWTs and tokens wrapped in additional Base64 and JSON encoding layers.

Designed for penetration testers working with Burp Suite.

## Features

- Automatic JWT extraction from Burp Suite HTTP request files
- Automatic detection of additional encoding layers
- Full JWT header, payload, and signature inspection
- HTTP baseline collection and response content comparison
- Offline JWT test-case generation
- Interactive claim modification
- Individual JWT test files
- `intruder.txt` wordlist export
- Base64 and JSON wrapping of existing JWTs
- Colour-coded terminal output
- No third-party dependencies

## Requirements

- Python 3
- A valid HTTP request saved as `request.txt`

## Usage

```bash
python rc-jwt.py
```

Running without arguments displays an interactive menu. No network requests are made unless baseline collection is selected.

## Command-Line Arguments

| Argument | Description |
|---|---|
| `-b`, `--baseline` | Collect HTTP baselines |
| `-j`, `--jwts` | Generate JWT test files offline |
| `--inspect` | Inspect the original JWT |
| `--wrap-file jwt.txt` | Apply additional encoding |
| `-h`, `--help` | Display available arguments |

## Output

Generated JWTs are saved as individual numbered text files, alongside:

- `intruder.txt` containing one JWT per line
- `manifest.txt` describing each test case

## Disclaimer

This tool is intended for authorised penetration testing, security assessments, educational purposes, and security research. Users are responsible for ensuring they have appropriate authorisation before testing any system.

## Author

Developed by Red Citadel Limited.
