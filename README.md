# Password Cracking & Credential Attack Suite

A comprehensive, standalone Python-based toolkit designed for ethical hacking, penetration testing, and educational purposes. This suite allows users to generate wordlists, extract hashes from live systems, simulate brute-force attacks, analyze password strength, and perform dictionary attacks.

## ⚠️ Ethical Disclaimer

**This tool is for EDUCATIONAL PURPOSES and AUTHORIZED SECURITY AUDITS ONLY.**

*   Do not use this tool on systems you do not own or do not have explicit permission to test.
*   The developers are not responsible for any misuse or damage caused by this tool.
*   Always obtain written consent before performing any security testing.

## Features

1.  **Dictionary Generator**: 
    *   **Seed-based**: Generate wordlists based on patterns, leetspeak, and common mutations.
    *   **Crunch Mode**: Generate all permutations of a character set (similar to Linux `crunch`).
2.  **Hash Extraction (Live)**:
    *   **Linux**: Automatically extracts and parses `/etc/shadow` (requires `sudo`). Filters out system accounts and identifies salted hashes.
    *   **Windows**: Exports SAM/SYSTEM hives using `reg save` (requires Admin) and parses PWDUMP files. Detects empty passwords and weak LM hashes.
3.  **Brute Force Simulator**: Estimates the time required to crack passwords of different lengths and algorithms.
4.  **Password Strength Analyzer**: Evaluates password complexity and entropy.
5.  **Password Cracker**: A built-in dictionary attack engine supporting MD5, SHA-256, NTLM, and Linux Shadow hashes.

## Installation

This tool is standalone and relies on standard Python libraries.

```bash
# Clone the repository
git clone https://github.com/sahil-bhardwaj-001/Password-Cracking-Credential-Attck-Suite.git

# Navigate to the directory
cd Password-Cracking-Credential-Attck-Suite

# Run the tool
python3 cli.py
```

### Requirements
*   Python 3.6+
*   **Linux**: Standard libraries (`crypt`, `spwd` may be used if available).
*   **Windows**: Standard libraries (`ctypes`, `subprocess`).

## Usage

Run the interactive CLI:
```bash
python3 cli.py
```

### Module Guide

1.  **Dictionary Generator**: Choose "Crunch Mode" for exhaustive permutations or Standard mode for pattern-based generation.
2.  **Hash Extraction**:
    *   Select your OS.
    *   **Press Enter** at the file prompt to attempt **Live Extraction** from the running system.
    *   Review the report for highlighted "Salted" or "Weak" hashes.
3.  **Password Cracker**:
    *   Provide a target hash or a file (standard PWDUMP or user:hash format).
    *   Select the matching algorithm (e.g., "Linux Shadow" for salted hashes).
    *   Provide a wordlist path.

## License

MIT License

Copyright (c) 2026 Sahil Bhardwaj. All Rights Reserved.

This project is licensed under the MIT License. See [LICENSE](LICENSE) file for details.
