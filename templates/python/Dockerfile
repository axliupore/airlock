FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        coreutils \
        python3 \
        python3-pip \
        python3-pytest \
        python3-numpy \
        python3-pandas \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /workspace /root /tmp /opt/wheels && chmod 1777 /tmp

# Build a tiny offline wheel so pip install can be tested without network.
COPY wheel_src /usr/local/src/wheel_src
COPY build_wheel.py /usr/local/src/build_wheel.py
RUN python3 /usr/local/src/build_wheel.py /usr/local/src/wheel_src /opt/wheels \
    && rm -rf /usr/local/src

# Strip setuid/setgid bits from the template layer.
RUN find / -xdev -perm /6000 -type f -exec chmod ug-s {} + 2>/dev/null || true

WORKDIR /workspace
CMD ["/bin/bash"]
