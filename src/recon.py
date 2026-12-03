import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor

PORTS = [6379, 2375, 10250]

def is_open(host, port, timeout=1.0):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        return result == 0

def scan_host(host):
    return [port for port in PORTS if is_open(host, port)]

def hosts_in(subnet):
    return [str(ip) for ip in ipaddress.ip_network(subnet).hosts()]

def scan_subnet(subnet, workers=100):
    results = {}
    hosts = hosts_in(subnet)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        found = pool.map(scan_host, hosts)
    for host, open_ports in zip(hosts, found):
        if open_ports:
            results[host] = open_ports
    return results
if __name__ == "__main__":
    print(scan_subnet("172.30.0.0/24"))
