FROM kalilinux/kali-rolling

ARG FULL=0
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget git file binutils sleuthkit tshark \
      p7zip-full unzip xxd cpio radare2 python3 python3-pip procps jq \
 && for p in nmap nikto yara bulk-extractor binwalk foremost tcpflow gdb ltrace strace \
      zip bzip2 xz-utils qemu-utils libimage-exiftool-perl pngcheck steghide \
      fcrackzip volatility3 sqlite3 tcpdump sqlmap whatweb gobuster ffuf dirb \
      wfuzz hydra exploitdb hashpump; do \
      apt-get install -y --no-install-recommends "$p" || echo "skip $p"; \
    done \
 && if [ "$FULL" = "1" ]; then \
      for p in wireshark-common fdisk ewf-tools imagemagick john wordlists \
        aircrack-ng ripgrep ruby ruby-dev build-essential; do \
        apt-get install -y --no-install-recommends "$p" || echo "skip $p"; \
      done; \
    fi \
 && apt-get clean && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man

RUN pip3 install --no-cache-dir --break-system-packages \
      pycryptodome z3-solver scapy pillow numpy gmpy2 sympy \
    || true

RUN if [ "$FULL" = "1" ]; then \
      pip3 install --no-cache-dir --break-system-packages pwntools capstone || true; \
      gem install zsteg --no-document || true; \
      gzip -dk /usr/share/wordlists/rockyou.txt.gz || true; \
    fi

# Install volatility3 with apt when available, otherwise use pip.
RUN (command -v vol >/dev/null 2>&1 || command -v volatility3 >/dev/null 2>&1 \
      || pip3 install --no-cache-dir --break-system-packages volatility3) \
 && (command -v vol >/dev/null 2>&1 \
      || ln -s "$(command -v volatility3)" /usr/local/bin/vol) \
 || true

WORKDIR /out
