NODE_BIN := $(shell which node)
NODE_INCLUDE ?= $(shell dirname $$(dirname $$(readlink -f $(NODE_BIN))))/include/node
FFI_INCLUDE := ../ffi/include
LIB_DIR := ../target/release
OUT := build/zenon_node.node

.PHONY: all clean test

all: $(OUT)

$(OUT): src/zenon_napi.c $(FFI_INCLUDE)/zenon.h
	@mkdir -p build
	gcc -shared -fPIC -O2 -Wall -Wextra -Werror \
		-I"$(NODE_INCLUDE)" -I"$(FFI_INCLUDE)" \
		-o $@ src/zenon_napi.c \
		-L"$(LIB_DIR)" -lzenon \
		-Wl,-rpath,'$$ORIGIN/../../target/release'

test: $(OUT)
	node test/test_zenon.mjs

clean:
	rm -rf build
