
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        redis-tools \
        docker.io \
        iproute2 \
        iputils-ping \
        nmap \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tool
CMD ["sleep", "infinity"]
