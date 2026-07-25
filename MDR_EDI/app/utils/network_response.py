import os
import subprocess
from ipaddress import ip_address


REAL_ISOLATION_ENABLED = os.environ.get("ENABLE_REAL_ISOLATION", "0") == "1"


def is_valid_ip(ip):
    try:
        ip_address(str(ip))
        return True
    except ValueError:
        return False


def get_rule_name(ip, direction):
    safe_ip = str(ip).replace(":", "_").replace(".", "_")
    return f"MiniSIEM_Block_{direction}_{safe_ip}"


def build_firewall_commands(ip):
    inbound_rule = get_rule_name(ip, "Inbound")
    outbound_rule = get_rule_name(ip, "Outbound")
    return [
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={inbound_rule}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
        ],
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={outbound_rule}",
            "dir=out",
            "action=block",
            f"remoteip={ip}",
        ],
    ]


def build_rollback_commands(ip):
    return [
        f'netsh advfirewall firewall delete rule name="{get_rule_name(ip, "Inbound")}"',
        f'netsh advfirewall firewall delete rule name="{get_rule_name(ip, "Outbound")}"',
    ]


def stringify_command(command):
    return " ".join(command)


def execute_firewall_commands(commands):
    results = []
    for command in commands:
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        results.append(
            {
                "command": stringify_command(command),
                "return_code": completed.returncode,
                "stdout": completed.stdout.strip(),
                "stderr": completed.stderr.strip(),
            }
        )
    return results


def isolate_node(ip, safe=False):
    if not is_valid_ip(ip):
        return {
            "action_taken": "Isolation Skipped",
            "isolation_mode": "invalid_target",
            "isolation_reason": f"'{ip}' is not a valid IP address.",
            "firewall_commands": [],
            "rollback_commands": [],
        }

    firewall_commands = build_firewall_commands(ip)
    rollback_commands = build_rollback_commands(ip)
    command_strings = [stringify_command(command) for command in firewall_commands]

    if safe or not REAL_ISOLATION_ENABLED:
        print(f"[ACTION] Firewall isolation simulated for IP: {ip}")
        for command in command_strings:
            print(f"[ACTION] Firewall command ready: {command}")
        return {
            "action_taken": "Node Isolated",
            "isolation_mode": "simulation",
            "isolation_reason": "Real firewall isolation is disabled. Set ENABLE_REAL_ISOLATION=1 to execute.",
            "firewall_command": command_strings[0],
            "firewall_commands": command_strings,
            "rollback_commands": rollback_commands,
        }

    print(f"[ACTION] Applying real firewall isolation for IP: {ip}")
    results = execute_firewall_commands(firewall_commands)
    success = all(result["return_code"] == 0 for result in results)
    return {
        "action_taken": "Node Isolated" if success else "Isolation Failed",
        "isolation_mode": "real_firewall",
        "isolation_reason": "Inbound and outbound Windows Firewall block rules applied."
        if success
        else "Firewall rule execution failed. Run Flask as Administrator and retry.",
        "firewall_command": command_strings[0],
        "firewall_commands": command_strings,
        "firewall_results": results,
        "rollback_commands": rollback_commands,
    }
