CC ?= cc
CFLAGS ?= -O2
LDLIBS ?= -lssl -lcrypto
BUILD ?= ../../build
SOURCES = server.c session.c relay.c

$(BUILD)/anytls-server: $(SOURCES) anytls.h Makefile
	mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Wpedantic -pthread $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@
