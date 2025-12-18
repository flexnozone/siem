import os

# Path to /etc/hosts
HOSTS_PATH = "/etc/hosts"
REDIRECT_IP = "127.0.0.1"

# Blacklist of domains to redirect to localhost
blacklist = [
    "malware.org"
]

def load_hosts():
    with open(HOSTS_PATH, "r") as f:
        return f.readlines()

def save_hosts(lines):
    with open(HOSTS_PATH, "w") as f:
        f.writelines(lines)

def update_hosts(blacklist):
    lines = load_hosts()
    new_lines = []
    existing_hosts = {}

    # Track domains already redirected
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            parts = stripped.split()
            if len(parts) >= 2 and parts[0] == REDIRECT_IP:
                existing_hosts[parts[1]] = line
        new_lines.append(line)

    # Add new blacklisted domains
    for domain in blacklist:
        if domain not in existing_hosts:
            entry = f"{REDIRECT_IP} {domain}\n"
            print(f"[+] Adding {domain} to /etc/hosts")
            new_lines.append(entry)

    # Remove entries that are no longer in blacklist
    cleaned_lines = []
    for line in new_lines:
        if any(
            line.strip() == f"{REDIRECT_IP} {domain}" or
            line.strip().startswith(f"{REDIRECT_IP} {domain} ")
            for domain in existing_hosts
            if domain not in blacklist
        ):
            print(f"[-] Removing {line.strip()} from /etc/hosts")
            continue
        cleaned_lines.append(line)

    save_hosts(cleaned_lines)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("❌ This script must be run as root.")
    else:
        update_hosts(blacklist)
