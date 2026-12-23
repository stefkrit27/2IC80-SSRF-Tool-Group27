import socket
import ipaddress
import sys
from concurrent.futures import ThreadPoolExecutor

PORTS = [6379, 2375, 10250]
SERVICES = {6379: "redis", 2375: "docker", 10250: "kubelet"}


def is_open(host, port, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    result = s.connect_ex((host, port))
    s.close()
    return result == 0


def scan_host(host):
    return [SERVICES[port] for port in PORTS if is_open(host, port)]


def hosts_in(subnet):
    return [str(ip) for ip in ipaddress.ip_network(subnet).hosts()]


def scan_subnet(subnet, workers=100):
    hosts = hosts_in(subnet)
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        found = pool.map(scan_host, hosts)
    for host, open_ports in zip(hosts, found):
        if open_ports:
            results[host] = open_ports
    return results


if __name__ == "__main__":
    subnet = sys.argv[1] if len(sys.argv) > 1 else "172.30.0.0/24"
    print(scan_subnet(subnet))