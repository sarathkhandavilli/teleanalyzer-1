# syntax=docker/dockerfile:1
FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1

# Install necessary tools and dependencies for building Wireshark and Python wheels
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    ca-certificates \
    build-essential \
    cmake \
    ninja-build \
    pkg-config \
    git \
    libpcap-dev \
    libssl-dev \
    libgcrypt20-dev \
    libgpg-error-dev \
    libglib2.0-dev \
    zlib1g-dev \
    libnghttp2-dev \
    libssh-dev \
    libkrb5-dev \
    libmaxminddb-dev \
    libc-ares-dev \
    libspeexdsp-dev \
    libgnutls28-dev \
    libxml2-dev \
    liblua5.4-dev \
    bison \
    flex \
    libbrotli-dev \
    libzstd-dev \
    libsnappy-dev \
    default-libmysqlclient-dev \
    default-mysql-client \
    unixodbc-dev \
    libffi-dev \
    # For some Python packages building wheels
    python3-dev \
    # optional but small
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Wireshark/tshark 4.4.7 (CLI only)
RUN wget https://www.wireshark.org/download/src/all-versions/wireshark-4.4.7.tar.xz && \
    tar -xf wireshark-4.4.7.tar.xz && \
    mkdir -p wireshark-4.4.7/build && cd wireshark-4.4.7/build && \
    cmake -GNinja \
      -DBUILD_wireshark=OFF \
      -DENABLE_QT5=OFF \
      -DENABLE_PCAP=ON \
      -DENABLE_LUA=ON \
      -DCMAKE_BUILD_TYPE=Release .. && \
    ninja && ninja install && \
    cd / && rm -rf wireshark-4.4.7 wireshark-4.4.7.tar.xz

# Ensure tshark is on PATH in common locations
RUN ln -sf /usr/local/bin/tshark /usr/bin/tshark || true

# Create the Wireshark preferences directory and set protocol-specific options
RUN mkdir -p /root/.config/wireshark && \
    echo "http2.desegment_http2_messages: TRUE" >> /root/.config/wireshark/preferences && \
    echo "http2.desegment_over_tcp: TRUE" >> /root/.config/wireshark/preferences && \
    echo "grpc.embedded_under_http2: TRUE" >> /root/.config/wireshark/preferences && \
    echo "ldap.desegment_ldap_messages: TRUE" >> /root/.config/wireshark/preferences && \
    echo "ldap.desegment: TRUE" >> /root/.config/wireshark/preferences && \
    echo "ldap.tcp.port: 89,3268,16611" >> /root/.config/wireshark/preferences && \
    echo "http2.decode_headers: TRUE" >> /root/.config/wireshark/preferences && \
    echo "http2.desegment_headers: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.desegment_headers: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.reassemble: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.null_decipher:  TRUE" >> /root/.config/wireshark/preferences && \
    echo "gtpv2.nas_eps: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.extraneous_data: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.ie_not_dis: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.mm.5gmm_cause: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.mm.message_type: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.sm.message_type: TRUE" >> /root/.config/wireshark/preferences && \
    echo "nas_5gs.sm.5gsm_cause: TRUE" >> /root/.config/wireshark/preferences

# Set up the working directory for your application
WORKDIR /src

# Remove any previous files in /src
RUN rm -rf /src/*

# Copy your application files into the container
COPY . .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir -r requirements.txt

# Create DB init script
RUN mkdir -p /src/scripts && printf '%s\n' \
    '#!/bin/sh' \
    'set -e' \
    'echo "[db-init] Waiting for DB ${DB_HOST:-mysql}:${DB_PORT:-3306}..."' \
    'ok=0' \
    'for i in $(seq 1 60); do' \
'  if mysqladmin ping --protocol=tcp --skip-ssl -h "${DB_HOST:-mysql}" -P "${DB_PORT:-3306}" -u"${DB_USER:-root}" -p"${DB_PASS:-}" --silent >/dev/null 2>&1; then' \
    '    echo "[db-init] DB is up"; ok=1; break; fi' \
    '  sleep 2;' \
    'done' \
    '[ "$ok" = "1" ] || echo "[db-init] DB ping failed after timeout; continuing anyway"' \
    'if [ -d /src/db_schema ]; then' \
    '  echo "[db-init] Applying SQL schemas from /src/db_schema"' \
    '  for f in /src/db_schema/*.sql; do' \
    '    [ -e "$f" ] || continue' \
    '    echo "[db-init] Applying $f"' \
    '    mysql --protocol=tcp --skip-ssl --force -h "${DB_HOST:-mysql}" -P "${DB_PORT:-3306}" -u"${DB_USER:-root}" -p"${DB_PASS:-}" "${DB_NAME:-cfd_veltris_ai}" < "$f" || true' \
    '  done' \
    'else' \
    '  echo "[db-init] No /src/db_schema directory found; skipping schema apply"' \
    'fi' \
    > /src/scripts/init_db.sh && chmod +x /src/scripts/init_db.sh

# Create a script to start your application (use POSIX sh for portability)
RUN printf '%s\n' \
    '#!/bin/sh' \
    '/src/scripts/init_db.sh' \
    'python /src/log_scheduler.py & ' \
    'python /src/pcap_scheduler.py & ' \
    'exec python /src/app.py' > /src/start.sh && \
    chmod +x /src/start.sh

EXPOSE 9001

# Set the default command to run the application
CMD ["/src/start.sh"]
