"""
Legal Port Scanner
------------------
A small learning tool that checks which TCP ports are open on a device.

It only scans this computer (loopback, for example 127.0.0.1) and private
home-network addresses (for example 192.168.x.x). Public Internet addresses
are refused.

Only scan devices you own or have written permission to test.
"""

import argparse
import ipaddress
import socket
import sys

# A function is a named block of instructions you can reuse.
# You "call" it when you need it, instead of copying the same code.
# The text between triple quotes under the name is a docstring:
# it explains what the function does.

DEFAULT_TARGET = "127.0.0.1"

# Short wait for each port. A closed port on this computer answers quickly.
# If a port does not answer in time, we treat it as closed.
DEFAULT_TIMEOUT = 0.5

# A range like 1-1024 is allowed. A bigger range is refused, to keep the scan short.
MAX_PORTS_IN_RANGE = 1024

# Networks we allow: this computer, and private addresses used on home networks.
# Anything else (a public Internet address) is refused.
ALLOWED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),      # this computer (IPv4 loopback)
    ipaddress.ip_network("10.0.0.0/8"),       # private network
    ipaddress.ip_network("172.16.0.0/12"),    # private network
    ipaddress.ip_network("192.168.0.0/16"),   # private network (typical home router)
    ipaddress.ip_network("::1/128"),          # this computer (IPv6 loopback)
    ipaddress.ip_network("fc00::/7"),         # private IPv6 network
)

# Small list of common ports, with a friendly name for beginners.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-alt",
}


def is_allowed_ip(address):
    """Return True if the IP address is this computer or a private network address."""
    ip = ipaddress.ip_address(address)
    for network in ALLOWED_NETWORKS:
        if ip in network:
            return True
    return False


def resolve_target(target):
    """Turn a target (IP address or name like localhost) into a list of IP addresses.

    Returns an empty list if the name cannot be found.
    """
    text = target.strip()
    # People sometimes write an IPv6 address between brackets, like [::1].
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]

    try:
        # If it is already an IP address, there is nothing to look up.
        ipaddress.ip_address(text)
        return [text]
    except ValueError:
        pass

    try:
        # getaddrinfo asks the computer for the IP addresses of a name.
        results = socket.getaddrinfo(text, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []

    addresses = []
    for result in results:
        address = result[4][0]
        # IPv6 can add a zone, like fe80::1%eth0. We only keep the address.
        if "%" in address:
            address = address.split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def check_target_is_allowed(target):
    """Decide if we may scan this target.

    Returns a dictionary:
    - allowed: True or False
    - address: the IP address we will scan (or None)
    - message: a sentence explaining the decision
    """
    addresses = resolve_target(target)
    if not addresses:
        return {
            "allowed": False,
            "address": None,
            "message": (
                "Could not find this target: " + target + ".\n"
                "Use 127.0.0.1 for this computer, or a private address such as 192.168.1.10."
            ),
        }

    blocked = []
    allowed = []
    for address in addresses:
        if is_allowed_ip(address):
            allowed.append(address)
        else:
            blocked.append(address)

    # If even one address is public, refuse the whole target.
    # This avoids scanning a public server by accident through a name.
    if blocked:
        return {
            "allowed": False,
            "address": None,
            "message": (
                "Refused: " + target + " points to an address that is not this "
                "computer or a private home network ("
                + ", ".join(blocked) + ").\n"
                "This tool only scans this computer (127.0.0.1) and private "
                "home-network addresses (for example 192.168.x.x).\n"
                "Only scan devices you own or have written permission to test."
            ),
        }

    # Prefer IPv4 when the name has both, because it is easier to read.
    chosen = allowed[0]
    for address in allowed:
        if ":" not in address:
            chosen = address
            break

    return {
        "allowed": True,
        "address": chosen,
        "message": "Target allowed: " + chosen + " (this computer or a private network).",
    }


def parse_ports(text):
    """Turn a port choice into a list of port numbers.

    Accepted forms:
    - empty text, or "common": the small list of common ports
    - one port: "80"
    - several ports: "22,80,443"
    - a range: "1-1024" (at most 1024 ports)

    Raises ValueError with a simple message if the text is not valid.
    """
    choice = text.strip().lower()
    if choice == "" or choice == "common":
        return list(COMMON_PORTS.keys())

    if "-" in choice and "," not in choice:
        return parse_port_range(choice)

    ports = []
    for part in choice.split(","):
        part = part.strip()
        if part == "":
            raise ValueError("Empty port in the list. Example: 22,80,443")
        port = parse_one_port(part)
        if port not in ports:
            ports.append(port)
    return ports


def parse_one_port(text):
    """Turn text into one port number between 1 and 65535."""
    if not text.isdigit():
        raise ValueError("Not a port number: " + text)
    port = int(text)
    if port < 1 or port > 65535:
        raise ValueError("A port must be between 1 and 65535. Got: " + text)
    return port


def parse_port_range(text):
    """Turn a range like 1-1024 into a list of ports. Refuse ranges that are too big."""
    parts = text.split("-")
    if len(parts) != 2:
        raise ValueError("A range must look like 1-1024.")
    start = parse_one_port(parts[0].strip())
    end = parse_one_port(parts[1].strip())
    if start > end:
        raise ValueError("The start of the range must be smaller than the end.")
    count = end - start + 1
    if count > MAX_PORTS_IN_RANGE:
        raise ValueError(
            "This range has " + str(count) + " ports. "
            "The maximum is " + str(MAX_PORTS_IN_RANGE) + " ports (for example 1-1024)."
        )
    # range(start, end + 1) includes the end number.
    return list(range(start, end + 1))


def service_name(port):
    """Return a friendly name for a common port, or '-' if we do not know it."""
    return COMMON_PORTS.get(port, "-")


def is_port_open(address, port, timeout):
    """Return True if a TCP connection to this address and port succeeds.

    This is a normal TCP connection (the same kind a browser uses).
    It does not use stealth techniques.
    """
    # AF_INET is IPv4. AF_INET6 is IPv6. ":" appears only in IPv6 addresses.
    if ":" in address:
        family = socket.AF_INET6
    else:
        family = socket.AF_INET

    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        # connect_ex returns 0 when the connection works (the port is open).
        # Any other number means closed, or no answer.
        result = sock.connect_ex((address, port))
        return result == 0
    except OSError:
        return False
    finally:
        sock.close()


def scan_ports(address, ports, timeout):
    """Check each port one by one and return a list of results.

    Each result is a dictionary with port, service and open (True or False).
    """
    results = []
    for port in ports:
        opened = is_port_open(address, port, timeout)
        results.append({
            "port": port,
            "service": service_name(port),
            "open": opened,
        })
    return results


def format_table(results, show_closed):
    """Build a text table. If show_closed is False, only open ports are listed."""
    lines = []
    lines.append(f"{'PORT':<8}{'SERVICE':<14}{'STATUS'}")
    lines.append(f"{'-' * 6:<8}{'-' * 12:<14}{'-' * 6}")

    shown = 0
    for item in results:
        if item["open"]:
            status = "open"
        else:
            status = "closed"
        if not show_closed and not item["open"]:
            continue
        lines.append(f"{item['port']:<8}{item['service']:<14}{status}")
        shown += 1

    if shown == 0:
        lines.append("(no open port in this list)")
    return "\n".join(lines)


def count_open(results):
    """Count how many ports are open."""
    total = 0
    for item in results:
        if item["open"]:
            total += 1
    return total


def print_beginner_tip(open_count):
    """Print a short defensive explanation for a beginner."""
    print()
    print("What this means")
    print("---------------")
    print("An open port means a program on that device is waiting for connections.")
    print("That can be useful (a website, a remote login), but every open port")
    print("is also a door. If you do not use a service, close it or turn it off.")
    print("This reduces what someone else on the network could try to reach.")
    if open_count == 0:
        print("No open port was found in the list you checked.")
    print()
    print("Legal reminder: only scan devices you own or have written permission to test.")


def build_parser():
    """Create the command-line options: target, ports, timeout."""
    parser = argparse.ArgumentParser(
        description=(
            "Check which TCP ports are open on this computer or on a private "
            "home-network address. Public Internet addresses are refused."
        )
    )
    parser.add_argument(
        "--target",
        default=DEFAULT_TARGET,
        help="IP address or name to check (default: 127.0.0.1, this computer)",
    )
    parser.add_argument(
        "--ports",
        default="common",
        help="common, one port (80), a list (22,80,443), or a range (1-1024)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="seconds to wait for each port (default: 0.5)",
    )
    return parser


def main(argv=None):
    """Run the scanner: check the target, check the ports, then show the table."""
    parser = build_parser()
    args = parser.parse_args(argv)

    print("Legal Port Scanner (this computer and private networks only)")
    print("Reminder: only scan devices you own or have written permission to test.")
    print()

    if args.timeout <= 0 or args.timeout > 5:
        print("The timeout must be greater than 0 and at most 5 seconds.")
        return 1

    decision = check_target_is_allowed(args.target)
    print(decision["message"])
    if not decision["allowed"]:
        return 1

    try:
        ports = parse_ports(args.ports)
    except ValueError as error:
        print("Invalid ports: " + str(error))
        return 1

    address = decision["address"]
    print("Scanning " + str(len(ports)) + " port(s) on " + address + " ...")
    results = scan_ports(address, ports, args.timeout)
    open_count = count_open(results)

    # A short list shows every port. A long range shows only the open ones,
    # so the screen stays readable.
    show_closed = len(ports) <= 30
    print()
    print(format_table(results, show_closed))
    print()
    print("Open ports:", open_count, "/", len(ports), "checked")
    print_beginner_tip(open_count)
    return 0


# This means: "only start the program when this file is run directly".
# If another file imports these functions (for example the tests),
# main() will not start by itself.
if __name__ == "__main__":
    sys.exit(main())
