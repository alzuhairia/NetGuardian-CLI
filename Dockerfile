FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# System packages needed by Scapy/psutil on slim images.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first for better layer cache reuse.
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy project metadata and source.
COPY pyproject.toml README.md ./
COPY netguardian_cli/ ./netguardian_cli/

# Install project entrypoint/script without reinstalling dependencies.
RUN pip install --no-deps .

ENTRYPOINT ["netguardian"]
CMD ["--help"]
