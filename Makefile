CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wno-unused-parameter
PREFIX ?= /usr/local
SRC = $(wildcard src/*.c)
OBJ = $(SRC:src/%.c=build/%.o)

all: netsim

netsim: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ)

build/%.o: src/%.c src/netsim.h src/cli.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<

check: netsim
	python3 tests/test_netsim.py

install: netsim
	install -Dm755 netsim $(DESTDIR)$(PREFIX)/bin/netsim

clean:
	rm -rf build netsim

.PHONY: all check install clean
