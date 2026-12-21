ZIG ?= zig
OUT := zig-out/bin/test_e2e

.PHONY: all check clean

all: $(OUT)

$(OUT): src/test_e2e.zig src/zenon.zig ../target/release/libzenon.so
	@mkdir -p zig-out/bin
	$(ZIG) build-exe src/test_e2e.zig -O safe -lc -L../target/release -lzenon -rpath '$$ORIGIN/../../../target/release' -femit-bin=$(OUT)

check: $(OUT)
	./$(OUT) --abi-check

clean:
	rm -rf zig-out .zig-cache
