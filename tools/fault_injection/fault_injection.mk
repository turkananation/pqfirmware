# Dedicated fault-injection and power-loss gate.
#
# Usage from the repository root:
#   make -f Makefile.pqfw -f tools/fault_injection/fault_injection.mk \
#     fault-injection fault-injection-asan
#
# It links the existing test translation units only - no test body is copied
# or changed - with a small driver (fault_main.cpp) so the result is reported
# separately from the aggregate host suite.

FAULT_TEST_SOURCES := tests/fault_inject/test_counter_fault.cpp \
	tests/fault_inject/test_fsm_fault.cpp \
	tests/fault_inject/test_zeroize_fault.cpp \
	tests/unit/test_boot_handoff.cpp \
	tests/unit/test_nvm_journal.cpp
FAULT_MAIN := tools/fault_injection/fault_main.cpp
FAULT_BINARY := $(BUILD)/pqfw_fault_injection
FAULT_ASAN_BINARY := $(BUILD)/pqfw_fault_injection_sanitize

$(FAULT_BINARY): $(LIB_SOURCES) $(BSP_SOURCES) $(FAULT_TEST_SOURCES) $(FAULT_MAIN) $(HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(TEST_CPPFLAGS) $(COMMON_FLAGS) \
		$(LIB_SOURCES) $(BSP_SOURCES) $(FAULT_TEST_SOURCES) $(FAULT_MAIN) -o $@

$(FAULT_ASAN_BINARY): $(LIB_SOURCES) $(BSP_SOURCES) $(FAULT_TEST_SOURCES) $(FAULT_MAIN) $(HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(TEST_CPPFLAGS) $(COMMON_FLAGS) $(SANITIZE_FLAGS) \
		$(LIB_SOURCES) $(BSP_SOURCES) $(FAULT_TEST_SOURCES) $(FAULT_MAIN) -o $@

.PHONY: fault-injection fault-injection-asan
fault-injection: $(FAULT_BINARY)
	./$(FAULT_BINARY)

fault-injection-asan: $(FAULT_ASAN_BINARY)
	UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./$(FAULT_ASAN_BINARY)
