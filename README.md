# Assessment Scripts

Scripts for automated security and performance assessment multiple environments.

## Overview

This project provides two Bash scripts to help system administrators and DevOps teams audit and improve the security and performance of installations. Each script generates a detailed report with actionable recommendations.

- [`nginx_assessment.sh`](nginx_assessment.sh): Checks NGINX installation, configuration, security headers, SSL/TLS, performance settings, logging, and more.
- [`php_assessment.sh`](php_assessment.sh): Audits PHP installation, extensions, dangerous functions, session and upload settings, error handling, Composer dependencies, and more.
- [`prepare.sh`](prepare.sh): Installs required system tools (e.g., `net-tools`).

## Features

- Color-coded output for easy identification of issues.
- Checks for critical, warning, and informational items.
- Saves a full report to `/tmp` with timestamp.
- Recommendations for best practices.
- No dependencies beyond standard Linux utilities and Bash.

## Usage

1. **Make scripts executable:**

   ```sh
   chmod +x nginx_assessment.sh
   chmod +x php_assessment.sh
   ```

2. **(Optional) Prepare your environment:**

   ```sh
   sudo ./prepare.sh
   ```

3. **Run the assessments (recommended with sudo for full checks):**

   ```sh
   sudo ./nginx_assessment.sh
   sudo ./php_assessment.sh
   ```

4. **Review the generated report files in `/tmp` (e.g., `/tmp/nginx_assessment_YYYYMMDD_HHMMSS.txt`).**

## Output Example

- `[✓]` PASS: Configuration is secure or optimal.
- `[!]` WARNING: Needs attention or improvement.
- `[✗]` CRITICAL: Immediate action required.
- `[i]` INFO: Informational item.
