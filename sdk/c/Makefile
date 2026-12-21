CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -I../ffi/include
LDFLAGS ?= -L../target/release -lzenon -Wl,-rpath,'$$ORIGIN/../target/release' -pthread

.PHONY: all clean check

all: test_zenon_c

test_zenon_c: test_zenon_c.c ../ffi/include/zenon.h
	$(CC) $(CFLAGS) test_zenon_c.c $(LDFLAGS) -o test_zenon_c

check: test_zenon_c
	./test_zenon_c --abi-check

clean:
	rm -f test_zenon_c
