CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -g -Wall -Wextra -Wpedantic -Werror \
	-Wconversion -Wsign-conversion -Wold-style-cast \
	-Wshadow -Wnon-virtual-dtor -fno-exceptions -fno-rtti
CPPFLAGS += -Iinclude

BUILD := build
SOURCES := src/hal.cpp src/accelerator.cpp
TEST_SOURCE := tests/test_pqfirmware.cpp
TEST_BINARY := $(BUILD)/pqfirmware_tests

.PHONY: all test tidy clean

all: $(TEST_BINARY)

$(BUILD):
	mkdir -p $(BUILD)

$(TEST_BINARY): $(SOURCES) $(TEST_SOURCE) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(SOURCES) $(TEST_SOURCE) -o $@

test: $(TEST_BINARY)
	./$(TEST_BINARY)

tidy:
	@command -v clang-tidy >/dev/null 2>&1 || { \
		echo "clang-tidy is not installed; the MISRA-oriented configuration was not executed" >&2; \
		exit 1; \
	}
	clang-tidy $(SOURCES) $(TEST_SOURCE) -- $(CPPFLAGS) $(CXXFLAGS)

clean:
	rm -rf $(BUILD)
