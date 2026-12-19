CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pthread
LDFLAGS ?= -static
OUT := build/task-storage-spawn-probe

.PHONY: all clean
all: $(OUT)

$(OUT): task_storage_spawn_probe.c
	mkdir -p build
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -rf build
