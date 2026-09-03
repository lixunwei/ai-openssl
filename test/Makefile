OPENSSL_DIR := ../build-dbg
CC ?= gcc
CFLAGS  := -I$(OPENSSL_DIR)/include -g -O0 -Wall -Wextra -Wno-unused-parameter
LDFLAGS := -L$(OPENSSL_DIR) -Wl,-rpath,$(abspath $(OPENSSL_DIR)) -lssl -lcrypto -lpthread -ldl

BINS := mtls_session_resumption mtls_psk_resumption

.PHONY: all run clean

all: $(BINS)

mtls_session_resumption: mtls_session_resumption.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

mtls_psk_resumption: mtls_psk_resumption.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

run: all
	./mtls_session_resumption
	@echo "----"
	./mtls_psk_resumption

clean:
	rm -f $(BINS) session.der psk_client.der psk_server.der