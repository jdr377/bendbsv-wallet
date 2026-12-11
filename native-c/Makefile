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

wallet_endpoint: wallet_endpoint.c wallet_http.c wallet_actions.c wallet_spend.c wallet_state.c wallet_outbox.c wallet_chain.c wallet_operator.c wallet_http.h wallet_actions.h wallet_state.h wallet_action_impl.h wallet_bytes.h wallet_outbox.h wallet_chain.h wallet_operator.h
	$(CC) $(CFLAGS) $(BENDBSV_CFLAGS) wallet_endpoint.c wallet_http.c wallet_actions.c wallet_spend.c wallet_state.c wallet_outbox.c wallet_chain.c wallet_operator.c $(BENDBSV_LIBS) -o wallet_endpoint

clean:
	rm -f wallet_shell header_archive wallet_endpoint
