#!/usr/bin/env python3
"""
Linux Security Triage & Incident Response Script
------------------------------------------------
Performs a quick health check to identify signs of compromise:
1. Suspicious network connections
2. High resource usage processes (Crypto miners)
3. Unknown users with shell access
4. Persistence mechanisms (Cron jobs)
5. Recently modified files (last 24 hours)
6. Command history anomalies

Generates a timestamped report file for further analysis.

License: MIT
"""

import subprocess
import sys
import os
from datetime import datetime

# --- Configuration ---
REPORT_FILENAME_PREFIX = "security_report"
HOURS_TO_CHECK_FILES = 24  # Look for files modified in the last X hours

# --- Colors for Terminal Output ---
class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    BOLD = '\033[1m'
    END = '\033[0m'

def run_command(cmd):
    """Executes a Linux shell command and returns stdout."""
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        return "Command timed out."
    except Exception as e:
        return f"Error executing command: {e}"

def get_header(title):
    """Returns a formatted section header."""
    return f"\n{'='*60}\n{Colors.BOLD}{Colors.BLUE}[+] {title}{Colors.END}\n{'='*60}"

def check_network():
    """Checks for active network connections."""
    output = []
    output.append(get_header("NETWORK CONNECTIONS (Established)"))
    
    cmd = "ss -tunapl | grep ESTAB || echo 'No established connections found.'"
    res = run_command(cmd)
    
    if "No established connections" in res:
        output.append(f"{Colors.GREEN}✅ No active TCP/UDP connections detected.{Colors.END}")
    else:
        output.append(f"{Colors.YELLOW}⚠️ Active connections found:{Colors.END}")
        output.append(res)
        output.append(f"\n{Colors.RED}❗ ACTION: Verify remote IPs. Look for unknown external connections.{Colors.END}")
    
    return "\n".join(output)

def check_processes():
    """Checks for processes with high CPU/Memory usage."""
    output = []
    output.append(get_header("TOP RESOURCE CONSUMING PROCESSES"))
    
    cmd = "ps aux --sort=-%cpu | head -n 6"
    res = run_command(cmd)
    
    output.append("Top 5 processes by CPU usage:")
    output.append(res)
    output.append(f"\n{Colors.YELLOW}💡 TIP: Look for processes with random names, high CPU % (possible miner), or running as unusual users.{Colors.END}")
    
    return "\n".join(output)

def check_users():
    """Checks for users with shell access."""
    output = []
    output.append(get_header("USERS WITH SHELL ACCESS"))
    
    cmd = "grep -E '/bin/(bash|sh|zsh)' /etc/passwd"
    res = run_command(cmd)
    
    if res:
        output.append("Users configured with a shell:")
        output.append(res)
        output.append(f"\n{Colors.YELLOW}💡 TIP: Except for 'root' and your known user, others should be investigated.{Colors.END}")
    else:
        output.append(f"{Colors.GREEN}✅ No users with standard shells found.{Colors.END}")
        
    return "\n".join(output)

def check_cron():
    """Checks for scheduled tasks (persistence)."""
    output = []
    output.append(get_header("PERSISTENCE: CRON JOBS"))
    
    cmds = [
        "cat /etc/crontab 2>/dev/null",
        "ls -la /var/spool/cron/crontabs/ 2>/dev/null",
        "ls -la /etc/cron.d/ 2>/dev/null"
    ]
    
    full_res = ""
    for c in cmds:
        r = run_command(c)
        if r and "No such file" not in r and "cannot access" not in r:
            full_res += f"\n>>> {c}\n{r}\n"
    
    if full_res:
        output.append("Found cron configurations:")
        output.append(full_res)
        output.append(f"\n{Colors.YELLOW}💡 TIP: Look for scripts downloading from URLs, running from /tmp, or executing every minute.{Colors.END}")
    else:
        output.append(f"{Colors.GREEN}✅ No obvious cron jobs found in standard locations.{Colors.END}")
        
    return "\n".join(output)

def check_fresh_files():
    """Searches for files modified in the last N hours."""
    output = []
    output.append(get_header(f"RECENTLY MODIFIED FILES (Last {HOURS_TO_CHECK_FILES} Hours)"))
    
    # Search in common attack vectors: /tmp, /var/tmp, /home, /opt, /root
    # Excludes proc/sys to avoid noise
    cmd = f"find /tmp /var/tmp /home /opt /root /var/www -type f -mmin -{HOURS_TO_CHECK_FILES*60} -ls 2>/dev/null | head -n 20"
    res = run_command(cmd)
    
    if res:
        output.append(f"Files modified recently (showing top 20):")
        output.append(res)
        output.append(f"\n{Colors.RED}❗ ACTION: Review these files immediately. Did you create them? If not, investigate!{Colors.END}")
    else:
        output.append(f"{Colors.GREEN}✅ No suspicious files modified in standard directories in the last {HOURS_TO_CHECK_FILES} hours.{Colors.END}")
        
    return "\n".join(output)

def check_history():
    """Checks command history for anomalies."""
    output = []
    output.append(get_header("COMMAND HISTORY ANOMALIES"))
    
    # Check current user history
    home = os.path.expanduser("~")
    hist_file = os.path.join(home, ".bash_history")
    
    if os.path.exists(hist_file):
        cmd = f"tail -n 20 {hist_file}"
        res = run_command(cmd)
        output.append(f"Last 20 commands for current user ({os.getenv('USER')}):")
        output.append(res if res else "(History is empty)")
        
        # Check for history clearing attempts
        clear_check = run_command(f"grep -i 'history -c' {hist_file} 2>/dev/null || grep -i 'rm.*history' {hist_file} 2>/dev/null")
        if clear_check:
            output.append(f"\n{Colors.RED}🚨 ALERT: Signs of history clearing detected!{Colors.END}")
            output.append(clear_check)
    else:
        output.append("No .bash_history found for current user.")
        
    output.append(f"\n{Colors.YELLOW}💡 TIP: Look for commands like 'wget', 'curl', 'chmod +x', 'nc', or history clearing.{Colors.END}")
    
    return "\n".join(output)

def save_report(report_content):
    """Saves the report to a file."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{REPORT_FILENAME_PREFIX}_{timestamp}.txt"
    
    try:
        # Strip ANSI color codes for the text file
        clean_content = report_content.replace('\033[91m', '').replace('\033[92m', '') \
                                      .replace('\033[93m', '').replace('\033[94m', '') \
                                      .replace('\033[1m', '').replace('\033[0m', '')
        
        with open(filename, 'w') as f:
            f.write(clean_content)
        
        print(f"\n{Colors.GREEN}💾 Report saved successfully to: {filename}{Colors.END}")
        return filename
    except Exception as e:
        print(f"\n{Colors.RED}❌ Failed to save report: {e}{Colors.END}")
        return None

def main():
    print(f"{Colors.GREEN}{Colors.BOLD}🛡️  LINUX SECURITY TRIAGE TOOL 🛡️{Colors.END}")
    print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Root check
    if os.geteuid() != 0:
        print(f"\n{Colors.RED}⚠️  WARNING: Not running as root. Some data may be hidden.{Colors.END}")
        print("For best results, run with: sudo python3 linux_security_triage.py\n")
        response = input("Continue anyway? (y/n): ")
        if response.lower() != 'y':
            sys.exit(0)

    full_report = []
    full_report.append(f"LINUX SECURITY TRIAGE REPORT")
    full_report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    full_report.append(f"Hostname: {run_command('hostname')}")
    full_report.append(f"Kernel: {run_command('uname -r')}")
    full_report.append("-" * 60)

    # Run checks
    sections = [
        check_network,
        check_processes,
        check_users,
        check_cron,
        check_fresh_files,
        check_history
    ]

    for section_func in sections:
        try:
            result = section_func()
            full_report.append(result)
        except Exception as e:
            full_report.append(f"\nError in {section_func.__name__}: {e}")

    full_report.append("\n" + "="*60)
    full_report.append("END OF REPORT")
    
    final_output = "\n".join(full_report)
    
    # Print to screen
    print(final_output)
    
    # Save to file
    save_report(final_output)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}⚠️  Script interrupted by user.{Colors.END}")
        sys.exit(0)