FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    wget \
    gnupg \
    libnss3 \
    libnspr4 \
    libdbus-1-3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libpango-1.0-0 \
    libcairo2 \
    libasound2 \
    fonts-liberation \
    smbclient \
    john \
    hashcat \
    pocl-opencl-icd \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Nuclei binary (custom templates only; no default template set bundled)
ARG NUCLEI_VERSION=3.3.7
RUN cd /tmp && \
    wget -q "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" && \
    unzip -q "nuclei_${NUCLEI_VERSION}_linux_amd64.zip" nuclei -d /usr/local/bin/ && \
    chmod +x /usr/local/bin/nuclei && \
    rm -f "nuclei_${NUCLEI_VERSION}_linux_amd64.zip"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Playwright chromium browser
RUN playwright install chromium --with-deps || \
    (playwright install chromium && \
    apt-get update && \
    apt-get install -y \
    libglib2.0-0 \
    libnss3 \
    libnspr4 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libdbus-1-3 \
    libxcb1 \
    libxkbcommon0 \
    libx11-6 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libpango-1.0-0 \
    libcairo2 \
    libasound2 \
    libatspi2.0-0 \
    && rm -rf /var/lib/apt/lists/*)

COPY scanner.py api.py database.py telegram_manager.py smb_scanner.py api_key_tester.py migrate_to_postgres.py cve_prober.py hash_identifier.py cracker.py nuclei_runner.py import_sqlite_backup.py ./
COPY wordlists ./wordlists
RUN mkdir -p results screenshots input data media/telegram

EXPOSE 8000

# Run migration script first, then start the API
CMD ["sh", "-c", "python migrate_to_postgres.py; python api.py"]
