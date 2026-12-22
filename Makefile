CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -g -Wall -Wextra -Wpedantic -Werror \
	-Wconversion -Wsign-conversion -Wold-style-cast \
	-Wshadow -Wnon-virtual-dtor -fno-exceptions -fno-rtti
CPPFLAGS += -Iinclude
THREAD_FLAGS := -pthread

BUILD := build
SOURCES := src/descriptor.cpp src/hal.cpp src/accelerator.cpp src/command_router.cpp
TEST_SOURCES := tests/main.cpp tests/test_descriptor.cpp tests/test_ring.cpp \
	tests/test_registers.cpp tests/test_router.cpp tests/test_end_to_end.cpp
HEADERS := $(shell find include -name '*.hpp')
TEST_HEADERS := $(wildcard tests/*.hpp)
TEST_BINARY := $(BUILD)/pqfirmware_tests

# Host-only instrumentation; never part of a firmware image.
SANITIZE_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer
TSAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer

.PHONY: all test test-sanitize test-tsan tidy clean

all: $(TEST_BINARY)

$(BUILD):
	mkdir -p $(BUILD)

$(TEST_BINARY): $(SOURCES) $(TEST_SOURCES) $(HEADERS) $(TEST_HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(THREAD_FLAGS) $(SOURCES) $(TEST_SOURCES) -o $@

test: $(TEST_BINARY)
	./$(TEST_BINARY)

test-sanitize: | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(SANITIZE_FLAGS) $(THREAD_FLAGS) \
		$(SOURCES) $(TEST_SOURCES) -o $(BUILD)/pqfirmware_tests_sanitize
	./$(BUILD)/pqfirmware_tests_sanitize

test-tsan: | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(TSAN_FLAGS) $(THREAD_FLAGS) \
		$(SOURCES) $(TEST_SOURCES) -o $(BUILD)/pqfirmware_tests_tsan
	@# Recent kernels randomize mappings beyond what TSan expects; run with
	@# ASLR disabled when setarch is available.
	@if command -v setarch >/dev/null 2>&1; then \
		setarch $$(uname -m) -R $(BUILD)/pqfirmware_tests_tsan; \
	else \
		$(BUILD)/pqfirmware_tests_tsan; \
	fi

tidy:
	@command -v clang-tidy >/dev/null 2>&1 || { \
		echo "clang-tidy is not installed; the MISRA-oriented configuration was not executed" >&2; \
		exit 1; \
	}
	clang-tidy $(SOURCES) $(TEST_SOURCES) -- $(CPPFLAGS) $(CXXFLAGS) $(THREAD_FLAGS)

clean:
	rm -rf $(BUILD)
