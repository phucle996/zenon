CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Werror -Iinclude -I../ffi/include
LDFLAGS ?= -L../target/release -lzenon -Wl,-rpath,'$$ORIGIN/../target/release' -pthread

.PHONY: all clean check

all: test_zenon_cpp

test_zenon_cpp: test_zenon_cpp.cpp include/zenon.hpp ../ffi/include/zenon.h
	$(CXX) $(CXXFLAGS) test_zenon_cpp.cpp $(LDFLAGS) -o test_zenon_cpp

check: test_zenon_cpp
	./test_zenon_cpp --abi-check

clean:
	rm -f test_zenon_cpp
