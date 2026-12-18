CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE
CPPFLAGS ?= -Iinclude
BIN := build/test-lifecycle

.PHONY: all test clean
all: $(BIN)

$(BIN): src/zp_lifecycle.c include/zp_lifecycle.h tests/test_lifecycle.c
	mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ src/zp_lifecycle.c tests/test_lifecycle.c

test: $(BIN)
	./$(BIN)

clean:
	rm -rf build
