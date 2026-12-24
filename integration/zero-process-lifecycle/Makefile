CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE
CPPFLAGS ?= -Iinclude
BIN := build/test-lifecycle
RPC_BIN := build/test-kernel-admission-rpc

.PHONY: all test clean
all: $(BIN) $(RPC_BIN)

$(BIN): src/zp_lifecycle.c include/zp_lifecycle.h tests/test_lifecycle.c
	mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ src/zp_lifecycle.c tests/test_lifecycle.c

$(RPC_BIN): src/zp_kernel_admission_rpc.c include/zp_kernel_admission_rpc.h include/zp_lifecycle.h tests/test_kernel_admission_rpc.c
	mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ src/zp_kernel_admission_rpc.c tests/test_kernel_admission_rpc.c

test: $(BIN) $(RPC_BIN)
	./$(BIN)
	./$(RPC_BIN)

clean:
	rm -rf build
