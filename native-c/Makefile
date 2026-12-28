CC ?= clang
CFLAGS ?= -std=c99 -O2 -Wall -Wextra -Werror

ifdef BENDBSV_PREFIX
  BENDBSV_CFLAGS := -I$(BENDBSV_PREFIX)/include
  BENDBSV_LIBS   := -L$(BENDBSV_PREFIX)/lib -lbendbsv -pthread
else
  BENDBSV_CFLAGS := $(shell pkg-config --cflags bendbsv)
  BENDBSV_LIBS   := $(shell pkg-config --libs bendbsv)
endif

all: wallet_shell header_archive wallet_endpoint

wallet_shell: wallet_shell.c
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) wallet_shell.c $(BENDBSV_LIBS) -o wallet_shell

header_archive: header_archive.c
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) header_archive.c $(BENDBSV_LIBS) -o header_archive

WALLET_SOURCES = wallet_http.c wallet_actions.c wallet_history.c wallet_crypto.c wallet_spend.c wallet_state.c wallet_outbox.c wallet_chain.c wallet_operator.c
WALLET_HEADERS = wallet_http.h wallet_actions.h wallet_state.h wallet_action_impl.h wallet_bytes.h wallet_outbox.h wallet_chain.h wallet_operator.h

wallet_endpoint: wallet_endpoint.c $(WALLET_SOURCES) $(WALLET_HEADERS)
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) wallet_endpoint.c $(WALLET_SOURCES) $(BENDBSV_LIBS) -o wallet_endpoint

test_reconcile: test_reconcile.c $(WALLET_SOURCES) $(WALLET_HEADERS)
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) test_reconcile.c $(WALLET_SOURCES) $(BENDBSV_LIBS) -o $@

test_signer: test_signer.c $(WALLET_SOURCES) $(WALLET_HEADERS)
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) test_signer.c $(filter-out wallet_spend.c,$(WALLET_SOURCES)) $(BENDBSV_LIBS) -o $@

test_brc100_boundaries: test_brc100_boundaries.c $(WALLET_SOURCES) $(WALLET_HEADERS)
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) test_brc100_boundaries.c $(WALLET_SOURCES) $(BENDBSV_LIBS) -o $@

test_brc100_list_outputs: test_brc100_list_outputs.c $(WALLET_SOURCES) $(WALLET_HEADERS)
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) test_brc100_list_outputs.c $(WALLET_SOURCES) $(BENDBSV_LIBS) -o $@

test_brc100_crypto_and_pschemes: test_brc100_crypto_and_pschemes.c $(WALLET_SOURCES) $(WALLET_HEADERS)
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) test_brc100_crypto_and_pschemes.c $(WALLET_SOURCES) $(BENDBSV_LIBS) -o $@

clean:
	rm -f wallet_shell header_archive wallet_endpoint test_reconcile test_signer test_brc100_boundaries test_brc100_list_outputs test_brc100_crypto_and_pschemes
