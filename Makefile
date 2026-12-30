CC            := gcc
CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -Iinclude -MMD -MP
CFLAGS        := $(CFLAGS_COMMON) -O2
LDFLAGS       := -pthread -lm

SRCS          := src/main.c src/server_epoll.c src/http.c src/dns.c src/rudp.c
OBJS          := $(SRCS:.c=.o)
DEPS          := $(SRCS:.c=.d)
BIN           := bin/miniserve

.PHONY: all release debug asan ubsan clean test bench valgrind

all: $(BIN)

release: clean all

$(BIN): $(OBJS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

debug: CFLAGS := $(CFLAGS_COMMON) -g -O0 -DMINISERVE_DEBUG
debug: clean $(BIN)

asan: CFLAGS  := $(CFLAGS_COMMON) -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
asan: LDFLAGS += -fsanitize=address,undefined
asan: clean $(BIN)

ubsan: CFLAGS  := $(CFLAGS_COMMON) -g -O1 -fsanitize=undefined -fno-omit-frame-pointer
ubsan: LDFLAGS += -fsanitize=undefined
ubsan: clean $(BIN)

clean:
	rm -rf src/*.o src/*.d bin

test: $(BIN)
	python3 tests/test_suite.py
	python3 tests/review3.py
	python3 tests/analyzer_integration.py

valgrind: $(BIN)
	python3 tests/test_suite.py --valgrind

bench: $(BIN)
	python3 tests/test_suite.py --bench

-include $(DEPS)
