JAVAC := $(shell which javac)
JAVA := $(shell which java)
JAVA_HOME ?= $(shell dirname $$(dirname $$(readlink -f $(JAVAC))))
JAR := $(shell [ -x "$(JAVA_HOME)/bin/jar" ] && echo "$(JAVA_HOME)/bin/jar")
FFI_INCLUDE := ../ffi/include
LIB_DIR := ../target/release
JNI_OUT := build/libzenon_jni.so
CLASSES_DIR := build/classes
JAR_OUT := build/zenon-client-0.3.0.jar
TEST_CLASSES_DIR := build/test-classes

JAVA_SRCS := $(wildcard src/com/zenon/*.java)

.PHONY: all jar test clean

all: $(JNI_OUT) $(CLASSES_DIR)/.stamp $(if $(JAR),jar,)

$(JNI_OUT): native/zenon_jni.c $(FFI_INCLUDE)/zenon.h
	@mkdir -p build
	gcc -shared -fPIC -O2 -Wall -Wextra -Werror \
		-I"$(JAVA_HOME)/include" -I"$(JAVA_HOME)/include/linux" -I"$(FFI_INCLUDE)" \
		-o $@ native/zenon_jni.c \
		-L"$(LIB_DIR)" -lzenon \
		-Wl,-rpath,'$$ORIGIN/../../target/release'

$(CLASSES_DIR)/.stamp: $(JAVA_SRCS)
	@mkdir -p $(CLASSES_DIR)
	$(JAVAC) --release 21 -Xlint:all -Werror -d $(CLASSES_DIR) $(JAVA_SRCS)
	@touch $@

jar: $(CLASSES_DIR)/.stamp
	$(JAR) cf $(JAR_OUT) -C $(CLASSES_DIR) .

$(TEST_CLASSES_DIR)/.stamp: test/ZenonE2ETest.java $(CLASSES_DIR)/.stamp
	@mkdir -p $(TEST_CLASSES_DIR)
	$(JAVAC) --release 21 -Xlint:all -Werror -cp $(CLASSES_DIR) -d $(TEST_CLASSES_DIR) test/ZenonE2ETest.java
	@touch $@

test: all $(TEST_CLASSES_DIR)/.stamp
	$(JAVA) -Djava.library.path=build -cp $(CLASSES_DIR):$(TEST_CLASSES_DIR) ZenonE2ETest

clean:
	rm -rf build
