# SSRF Detection and Exploitation Tool (2IC80, Group 27)

An automated tool that discovers misconfigured, SSRF-reachable services, exploits
them, and pivots through a compromised service to reach an internal backend that
is not directly accessible. Built for the TU/e course 2IC80 (Laboratory on
Offensive Computer Security).

The tool and its target lab run entirely in local Docker containers. Everything
here is for authorized coursework in an isolated setting only. Do not point it at
any system you do not own or have explicit permission to test.

## What it does

The tool models a full attack chain against three commonly exposed services:

1. Recon: scan a host or subnet for exposed services (Redis 6379, Docker daemon
   2375, Kubelet 10250) and fingerprint what is open.
2. Exploit: for each service found, run the matching module.
   - Redis (6379): unauthenticated Redis access.
   - Docker daemon (2375): unauthenticated Docker Engine API, giving host
     filesystem access. This is also the pivot.
   - Kubelet (10250): exposed Kubelet exec on a Kubernetes node.
3. Pivot: use the compromised Docker daemon, which is dual-homed on the frontend
   and internal networks, to reach the internal backend the attacker cannot see
   directly.
4. Report: collect the results of the chain.

## Lab environment

The target lab is defined in `environment/docker-compose.yml`. It is
intentionally vulnerable and publishes no ports to the host.

```
frontend 172.30.0.0/24 (reachable by attacker)     internal 172.31.0.0/24
  attacker  172.30.0.100                              backend 172.31.0.30:8080
  redis     172.30.0.10:6379                            (not directly reachable)
  dockerd   172.30.0.20:2375  (also on internal)  ->    reachable via the pivot
```

The attacker container can see Redis and the Docker daemon but not the backend.
The Docker daemon sits on both networks, so compromising it opens the path to the
backend. Reading the backend flag is proof the pivot worked.

Full lab setup, verification, and teardown steps are in
`environment/README.md`.

## Repository layout

```
environment/        Intentionally vulnerable target lab (docker-compose)
  attacker/         Attacker container image (where the tool runs)
  backend/          Internal objective: serves the flag over HTTP
  kubelet-stretch/  kind config for the Kubelet target
src/
  recon.py            Port scanner and service fingerprinting
  redis_exploit.py    Redis (6379) exploit
  exploits/docker/    Docker daemon (2375) exploit and lateral-movement pivot
  demo_docker.py      Standalone end-to-end demo of the Docker chain
  orchestrator.py     Ties recon -> exploit -> pivot -> report together
  cli.py              Command-line entry point
  reporter.py         Report generation
requirements.txt
```

Note: modules are being integrated from feature branches, so not every file is
present on every branch yet.

## Setup

Requires Docker Engine and the Docker Compose plugin (Docker Desktop works),
plus Python 3.12 and Git.

Start the lab:

```bash
cd environment
docker compose up -d --build
docker compose ps
```

Wait until all four services (`ocs-redis`, `ocs-dockerd`, `ocs-backend`,
`ocs-attacker`) show `Up`.

The tool runs from inside the attacker container, which mounts `src/` at `/tool`:

```bash
docker compose exec attacker python <tool>.py
```

## Usage

Scan the frontend network for exposed services:

```bash
docker compose exec attacker python recon.py
```

Run the Docker exploit chain end to end (host access, then pivot to the internal
backend):

```bash
docker compose exec attacker python demo_docker.py
```

Once the orchestrator is integrated, the full chain runs from a single entry
point (recon -> pick exploit -> run -> pivot -> report). See `src/cli.py`.

## Teardown

```bash
cd environment
docker compose down -v
```

## Team

Group 27:
Stefanos Kritikos.
Tudor Poenaru
Tudor Ignat
Stefan Zica