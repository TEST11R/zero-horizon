CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pthread
LDFLAGS ?= -static
PYTHON ?= python3
BPF_HEADER ?= /usr/include/linux/bpf.h
OUT := build/task-storage-spawn-probe

.PHONY: all clean check-command-enum
all: check-command-enum $(OUT)

check-command-enum:
	$(PYTHON) check_bpf_command_enum.py --header "$(BPF_HEADER)"

$(OUT): task_storage_spawn_probe.c Makefile
	mkdir -p build
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -rf build
