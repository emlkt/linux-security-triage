# Linux Security Triage Tool

A lightweight Python script for rapid incident response and system health checks on Linux environments.

## Overview

This tool automates the initial triage process by checking key indicators of compromise (IOCs) such as suspicious network connections, high-resource processes, persistence mechanisms, and recently modified files.

It generates a detailed timestamped report suitable for documentation and further analysis.

**Key Features:**
- **Network Analysis**: Detects active established connections.
- **Process Monitoring**: Identifies top CPU-consuming processes (potential crypto miners).
- **User Audit**: Lists users with shell access.
- **Persistence Check**: Scans Cron jobs for suspicious scheduled tasks.
- **File System Forensics**: Finds files modified in the last 24 hours.
- **History Analysis**: Checks for command history anomalies or clearing attempts.
- **Automated Reporting**: Saves a clean text report with a timestamp.
- **Zero Dependencies**: Uses only standard Python libraries and built-in Linux commands.

## How It Works

The script executes a series of safe, read-only system commands (e.g., `ss`, `ps`, `find`, `grep`) to gather state information. It does **not** modify any system files or interfere with running processes.

### Checks Performed:
1.  **Network**: `ss -tunapl | grep ESTAB`
2.  **Processes**: `ps aux --sort=-%cpu`
3.  **Users**: `/etc/passwd` analysis
4.  **Cron**: `/etc/crontab`, `/var/spool/cron`, `/etc/cron.d`
5.  **Fresh Files**: `find` for files modified < 24h ago in critical directories (`/tmp`, `/home`, `/var/www`, etc.)
6.  **History**: `.bash_history` inspection

## Usage

### Prerequisites
- Python 3 (pre-installed on most Linux distributions)
- Root/Sudo privileges (recommended for full visibility)

### 1. Download the Script
Clone this repository or download the `linux_security_triage.py` file directly.

```bash
git clone https://github.com/emlkt/linux-security-triage.git
cd linux-security-triage
```

### 2. Make Executable (Optional)
```bash
chmod +x linux_security_triage.py
```

### 3. Run the Tool
For the most comprehensive results, run with `sudo`:

```bash
sudo python3 linux_security_triage.py
```

*If run without sudo, some system-level logs may be inaccessible.*

### 4. Analyze the Output
- The script prints a color-coded report to the terminal.
- A plain-text report is automatically saved as `security_report_YYYYMMDD_HHMMSS.txt` in the current directory.

## Example Output

```text
🛡️ LINUX SECURITY TRIAGE TOOL 🛡️
Started at: 2023-10-27 10:00:00

============================================================
[+] RECENTLY MODIFIED FILES (Last 24 Hours)
============================================================
Files modified recently (showing top 20):
...
 ACTION: Review these files immediately. Did you create them? If not, investigate!

...
 Report saved successfully to: security_report_20231027_100000.txt
```

## License
MIT License