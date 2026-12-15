# Cyber Clarity AI — QNX SDP 8.0 Cross-Compilation & Host Verification Makefile
#
# QNX SDP 8.0 Target Builds (after sourcing $QNX_BASE/qnxsdp-env.sh):
#   make ARCH=aarch64le               # ARM64 (Raspberry Pi 4 / automotive SoCs) with OpenSSL TLS
#   make ARCH=x86_64                  # x86_64 (QNX 8.0 QEMU VM / industrial PC) with OpenSSL TLS
#   make ARCH=aarch64le ENABLE_TLS=0  # Lab-only build without OpenSSL (requires CYBER_CLARITY_INSECURE_HTTP=1)
#   make secpol                       # Compile QNX 8.0 security policy via secpolcompile
#
# Non-QNX Host POSIX Logic Self-Test (runs on Linux/macOS CI without QNX SDP):
#   make host-test

ARCH ?= aarch64le
ENABLE_TLS ?= 1

QCC := qcc
SECPOLCOMPILE := secpolcompile
TARGET_FLAG := -Vgcc_nto$(ARCH)

HARDENING_CFLAGS := -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
HARDENING_LDFLAGS := -pie -Wl,-z,relro,-z,now

CFLAGS := $(TARGET_FLAG) -Wall -Wextra -O2 -D_QNX_SOURCE -DENABLE_TLS=$(ENABLE_TLS) $(HARDENING_CFLAGS)
LDFLAGS := $(TARGET_FLAG) $(HARDENING_LDFLAGS) -lslog2 -lsocket

ifeq ($(ENABLE_TLS),1)
LDFLAGS += -lssl -lcrypto
endif

SRC := src/cyber_clarity_qnx_agent.c
BIN := build/cyber_clarity_qnx_agent_$(ARCH)
SECPOL_SRC := secpol/cyber_clarity.secpol
SECPOL_BIN := build/secpol.bin
HOST_TEST_BIN := build/cyber_clarity_host_selftest

.PHONY: all secpol host-test clean

all: $(BIN)

$(BIN): $(SRC)
	@mkdir -p build
	$(QCC) $(CFLAGS) $(SRC) -o $(BIN) $(LDFLAGS)
	@echo "Built QNX 8.0 binary: $(BIN) (ENABLE_TLS=$(ENABLE_TLS))"

secpol: $(SECPOL_BIN)

$(SECPOL_BIN): $(SECPOL_SRC)
	@mkdir -p build
	$(SECPOLCOMPILE) -o $(SECPOL_BIN) $(SECPOL_SRC)
	@echo "Compiled QNX 8.0 security policy: $(SECPOL_BIN)"

host-test: $(SRC)
	@mkdir -p build
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 -DENABLE_TLS=0 $(SRC) -o $(HOST_TEST_BIN)
	./$(HOST_TEST_BIN) --self-test

clean:
	rm -rf build
