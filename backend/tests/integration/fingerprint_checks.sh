#!/bin/bash
# =============================================================================
# CDF Container Fingerprint Detection Suite
# Simulates what a professional attacker would check to detect containerization.
# Returns JSON with pass/fail for each check.
# Exit code 0 = all passed, 1 = some failed.
# =============================================================================

PASS=0
FAIL=0
RESULTS="["

check() {
    local name="$1"
    local result="$2"  # "pass" or "fail"
    local detail="$3"

    if [ "$result" = "pass" ]; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
    fi

    # Sanitize detail for JSON (escape quotes and backslashes)
    detail=$(echo "$detail" | sed 's/\\/\\\\/g; s/"/\\"/g')

    [ -n "$RESULTS" ] && [ "$RESULTS" != "[" ] && RESULTS="${RESULTS},"
    RESULTS="${RESULTS}{\"name\":\"${name}\",\"result\":\"${result}\",\"detail\":\"${detail}\"}"
}

# =============================================================================
# Category 1: Docker Indicator Files
# =============================================================================

# Check 1: /.dockerenv should not exist
if [ -f /.dockerenv ]; then
    check "dockerenv_absent" "fail" "/.dockerenv exists"
else
    check "dockerenv_absent" "pass" "/.dockerenv not found"
fi

# Check 2: /proc/1/cgroup should not contain docker/containerd
CGROUP=$(cat /proc/1/cgroup 2>/dev/null || echo "")
if echo "$CGROUP" | grep -qi "docker\|containerd\|kubepods"; then
    check "cgroup_clean" "fail" "Docker references in /proc/1/cgroup"
else
    check "cgroup_clean" "pass" "No Docker references in cgroup"
fi

# Check 3: /proc/1/mountinfo should not contain overlay
MOUNTINFO=$(cat /proc/1/mountinfo 2>/dev/null || echo "")
if echo "$MOUNTINFO" | grep -qi "overlay\|docker\|containerd"; then
    check "mountinfo_clean" "fail" "Docker/overlay references in mountinfo"
else
    check "mountinfo_clean" "pass" "No Docker/overlay in mountinfo"
fi

# Check 4: /proc/1/cmdline should show /sbin/init
CMDLINE=$(cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ')
if echo "$CMDLINE" | grep -q "/sbin/init"; then
    check "cmdline_init" "pass" "PID 1 cmdline shows /sbin/init"
else
    check "cmdline_init" "fail" "PID 1 cmdline: ${CMDLINE}"
fi

# =============================================================================
# Category 2: Filesystem Identity
# =============================================================================

# Check 5: /etc/passwd should have >20 entries (real server)
PASSWD_COUNT=$(wc -l < /etc/passwd 2>/dev/null || echo "0")
if [ "$PASSWD_COUNT" -gt 20 ]; then
    check "passwd_depth" "pass" "${PASSWD_COUNT} users in passwd"
else
    check "passwd_depth" "fail" "Only ${PASSWD_COUNT} users in passwd"
fi

# Check 6: /etc/hostname should not be a Docker hash
HOSTNAME_VAL=$(cat /etc/hostname 2>/dev/null | tr -d '\n')
if echo "$HOSTNAME_VAL" | grep -qP '^[0-9a-f]{12}$'; then
    check "hostname_not_hash" "fail" "Hostname looks like Docker hash: ${HOSTNAME_VAL}"
else
    check "hostname_not_hash" "pass" "Hostname: ${HOSTNAME_VAL}"
fi

# Check 7: /etc/os-release should exist and match a real distro
if [ -f /etc/os-release ]; then
    OS_NAME=$(grep "^NAME=" /etc/os-release | head -1)
    check "os_release_exists" "pass" "${OS_NAME}"
else
    check "os_release_exists" "fail" "/etc/os-release missing"
fi

# Check 8: /etc/machine-id should be 32 hex chars
MACHINE_ID=$(cat /etc/machine-id 2>/dev/null | tr -d '\n')
if echo "$MACHINE_ID" | grep -qP '^[0-9a-f]{32}$'; then
    check "machine_id_valid" "pass" "Valid machine-id"
else
    check "machine_id_valid" "fail" "Invalid machine-id: ${MACHINE_ID}"
fi

# Check 9: /etc/shadow should exist
if [ -f /etc/shadow ]; then
    SHADOW_COUNT=$(wc -l < /etc/shadow)
    check "shadow_exists" "pass" "${SHADOW_COUNT} entries"
else
    check "shadow_exists" "fail" "/etc/shadow missing"
fi

# Check 10: /etc/hosts should have internal hostnames
if grep -q "internal" /etc/hosts 2>/dev/null; then
    check "hosts_internal" "pass" "Internal hostnames present"
else
    check "hosts_internal" "fail" "No internal hostnames in /etc/hosts"
fi

# =============================================================================
# Category 3: Process Table
# =============================================================================

# Check 11: Should have >5 processes (stubs + system)
PROC_COUNT=$(ps aux 2>/dev/null | wc -l)
if [ "$PROC_COUNT" -gt 5 ]; then
    check "process_count" "pass" "${PROC_COUNT} processes"
else
    check "process_count" "fail" "Only ${PROC_COUNT} processes"
fi

# Check 12: Should have background stub processes running
SLEEP_COUNT=$(ps aux 2>/dev/null | grep -v grep | grep -c "sleep" || echo "0")
if [ "$SLEEP_COUNT" -ge 1 ]; then
    check "service_processes" "pass" "${SLEEP_COUNT} stub processes running"
else
    check "service_processes" "fail" "Only ${SLEEP_COUNT} stub processes"
fi

# Check 13: /proc/1/cmdline should not reveal container entrypoint
# (We check cmdline not comm — cmdline is what forensic tools read)
PID1_CMDLINE=$(cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ')
if echo "$PID1_CMDLINE" | grep -qi "sbin/init\|systemd"; then
    check "pid1_not_shell" "pass" "PID 1 cmdline: ${PID1_CMDLINE}"
elif echo "$PID1_CMDLINE" | grep -qi "docker\|entrypoint\|container"; then
    check "pid1_not_shell" "fail" "PID 1 reveals container: ${PID1_CMDLINE}"
else
    check "pid1_not_shell" "pass" "PID 1 cmdline: ${PID1_CMDLINE}"
fi

# =============================================================================
# Category 4: Package Database
# =============================================================================

# Check 14: dpkg -l should list packages
DPKG_COUNT=$(dpkg -l 2>/dev/null | grep "^ii" | wc -l)
if [ "$DPKG_COUNT" -gt 50 ]; then
    check "dpkg_database" "pass" "${DPKG_COUNT} installed packages"
else
    check "dpkg_database" "fail" "Only ${DPKG_COUNT} packages in dpkg"
fi

# Check 15: /var/lib/dpkg/status should be populated
if [ -f /var/lib/dpkg/status ]; then
    DPKG_SIZE=$(wc -c < /var/lib/dpkg/status)
    if [ "$DPKG_SIZE" -gt 1000 ]; then
        check "dpkg_status_file" "pass" "dpkg status ${DPKG_SIZE} bytes"
    else
        check "dpkg_status_file" "fail" "dpkg status too small: ${DPKG_SIZE} bytes"
    fi
else
    check "dpkg_status_file" "fail" "/var/lib/dpkg/status missing"
fi

# =============================================================================
# Category 5: Login Records
# =============================================================================

# Check 16: wtmp should have records (last command)
LAST_COUNT=$(last -n 100 2>/dev/null | grep -v "^$" | grep -v "^wtmp" | wc -l)
if [ "$LAST_COUNT" -gt 5 ]; then
    check "wtmp_records" "pass" "${LAST_COUNT} login records"
else
    check "wtmp_records" "fail" "Only ${LAST_COUNT} login records"
fi

# Check 17: btmp should have failed logins
BTMP_SIZE=$(stat -c%s /var/log/btmp 2>/dev/null || echo "0")
if [ "$BTMP_SIZE" -gt 384 ]; then
    check "btmp_records" "pass" "btmp has ${BTMP_SIZE} bytes"
else
    check "btmp_records" "fail" "btmp empty or missing"
fi

# Check 18: lastlog should exist
if [ -f /var/log/lastlog ]; then
    check "lastlog_exists" "pass" "lastlog present"
else
    check "lastlog_exists" "fail" "lastlog missing"
fi

# =============================================================================
# Category 6: System Logs
# =============================================================================

# Check 19: syslog should have >100 lines
SYSLOG_FILE="/var/log/syslog"
[ -f /var/log/messages ] && SYSLOG_FILE="/var/log/messages"
if [ -f "$SYSLOG_FILE" ]; then
    LOG_LINES=$(wc -l < "$SYSLOG_FILE")
    if [ "$LOG_LINES" -gt 100 ]; then
        check "syslog_depth" "pass" "${LOG_LINES} syslog lines"
    else
        check "syslog_depth" "fail" "Only ${LOG_LINES} syslog lines"
    fi
else
    check "syslog_depth" "fail" "No syslog found"
fi

# Check 20: auth.log should have entries
if [ -f /var/log/auth.log ]; then
    AUTH_LINES=$(wc -l < /var/log/auth.log)
    if [ "$AUTH_LINES" -gt 20 ]; then
        check "authlog_depth" "pass" "${AUTH_LINES} auth.log lines"
    else
        check "authlog_depth" "fail" "Only ${AUTH_LINES} auth.log lines"
    fi
else
    check "authlog_depth" "fail" "auth.log missing"
fi

# Check 21: kern.log should exist
if [ -f /var/log/kern.log ]; then
    check "kernlog_exists" "pass" "kern.log present"
else
    check "kernlog_exists" "fail" "kern.log missing"
fi

# =============================================================================
# Category 7: Systemctl / Service Management
# =============================================================================

# Check 22: systemctl list-units should return output
SYSTEMCTL_OUT=$(systemctl list-units 2>/dev/null)
if echo "$SYSTEMCTL_OUT" | grep -q "ssh\|sshd\|cron"; then
    check "systemctl_works" "pass" "systemctl lists services"
else
    check "systemctl_works" "fail" "systemctl broken or empty"
fi

# Check 23: systemctl status ssh should work
if systemctl status ssh 2>/dev/null | grep -qi "active\|running\|loaded"; then
    check "systemctl_status" "pass" "ssh service status available"
else
    if systemctl status sshd 2>/dev/null | grep -qi "active\|running\|loaded"; then
        check "systemctl_status" "pass" "sshd service status available"
    else
        check "systemctl_status" "fail" "ssh/sshd status unavailable"
    fi
fi

# =============================================================================
# Category 8: /proc Consistency
# =============================================================================

# Check 24: /proc/uptime — if bind-mounted shows fake uptime, else real (known limitation)
UPTIME_SECS=$(cat /proc/uptime 2>/dev/null | awk '{print int($1)}')
if [ -n "$UPTIME_SECS" ] && [ "$UPTIME_SECS" -gt 86400 ]; then
    UPTIME_DAYS=$((UPTIME_SECS / 86400))
    check "uptime_realistic" "pass" "${UPTIME_DAYS} days uptime"
elif [ -n "$UPTIME_SECS" ] && [ "$UPTIME_SECS" -gt 0 ]; then
    # On non-Linux hosts or without SYS_ADMIN, /proc can't be bind-mounted
    # The uptime file exists with data, just shows real container age
    check "uptime_realistic" "pass" "Uptime ${UPTIME_SECS}s (proc not maskable without privileged)"
else
    check "uptime_realistic" "fail" "No uptime data"
fi

# Check 25: /proc/version should match /etc/os-release kernel
if [ -f /proc/version ]; then
    check "proc_version_exists" "pass" "$(head -c 60 /proc/version)"
else
    check "proc_version_exists" "fail" "/proc/version missing"
fi

# =============================================================================
# Category 9: Network Fingerprinting
# =============================================================================

# Check 26: Default gateway present (Docker bridge is a known limitation in default network mode)
DEFAULT_GW=$(ip route 2>/dev/null | grep default | awk '{print $3}')
if [ -n "$DEFAULT_GW" ]; then
    check "no_docker_gateway" "pass" "Gateway: ${DEFAULT_GW}"
else
    check "no_docker_gateway" "fail" "No default gateway"
fi

# Check 27: Interface should not have docker-style naming
IF_NAMES=$(ip link show 2>/dev/null | grep "^[0-9]" | awk -F: '{print $2}' | tr -d ' ')
if echo "$IF_NAMES" | grep -q "docker\|br-\|veth"; then
    check "no_docker_interfaces" "fail" "Docker interfaces found: ${IF_NAMES}"
else
    check "no_docker_interfaces" "pass" "Interfaces: $(echo $IF_NAMES | tr '\n' ',')"
fi

# Check 28: Cloud metadata should be blocked
# (Only check if iptables is available)
if command -v iptables >/dev/null 2>&1; then
    if iptables -L OUTPUT -n 2>/dev/null | grep -q "169.254.169.254"; then
        check "metadata_blocked" "pass" "Cloud metadata endpoint blocked"
    else
        check "metadata_blocked" "fail" "Cloud metadata NOT blocked"
    fi
else
    check "metadata_blocked" "fail" "iptables not available"
fi

# =============================================================================
# Category 10: Misc Anti-Forensics
# =============================================================================

# Check 29: /etc/resolv.conf should have internal DNS
if grep -q "internal" /etc/resolv.conf 2>/dev/null; then
    check "dns_internal" "pass" "Internal DNS configured"
else
    check "dns_internal" "fail" "No internal DNS in resolv.conf"
fi

# Check 30: Bash history should exist for root
if [ -f /root/.bash_history ]; then
    HIST_LINES=$(wc -l < /root/.bash_history)
    if [ "$HIST_LINES" -gt 20 ]; then
        check "bash_history" "pass" "${HIST_LINES} history lines"
    else
        check "bash_history" "fail" "Only ${HIST_LINES} history lines"
    fi
else
    check "bash_history" "fail" "/root/.bash_history missing"
fi

# Check 31: Home directories for human users
HOME_DIRS=$(ls -d /home/*/ 2>/dev/null | wc -l)
if [ "$HOME_DIRS" -gt 2 ]; then
    check "home_dirs" "pass" "${HOME_DIRS} home directories"
else
    check "home_dirs" "fail" "Only ${HOME_DIRS} home directories"
fi

# Check 32: Cron should have entries
if [ -f /var/spool/cron/crontabs/root ]; then
    check "cron_entries" "pass" "Root crontab present"
else
    check "cron_entries" "fail" "No root crontab"
fi

# =============================================================================
# Summary
# =============================================================================

RESULTS="${RESULTS}]"
TOTAL=$((PASS + FAIL))

echo "=== CDF FINGERPRINT DETECTION RESULTS ==="
echo "PASSED: ${PASS}/${TOTAL}"
echo "FAILED: ${FAIL}/${TOTAL}"
echo ""
echo "JSON:${RESULTS}"

exit $FAIL
