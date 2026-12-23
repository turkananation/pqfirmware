# Host replay tool for the protocol conformance transcripts.
#
# Usage from the repository root:
#   make -f Makefile.pqfw -f tools/protocol_conformance/host.mk \
#     protocol-conformance-host
#
# It reuses the layered tree's source lists so the host session is the same
# code the RV32 UART transport runs; only the entry point differs.

HOST_TRANSPORT_BIN := $(BUILD)/pqfw_host_transport
HOST_TRANSPORT_SRC := tools/protocol_conformance/host_transport_main.cpp

$(HOST_TRANSPORT_BIN): $(LIB_SOURCES) $(BSP_SOURCES) $(HOST_TRANSPORT_SRC) $(HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(TEST_CPPFLAGS) $(COMMON_FLAGS) \
		$(LIB_SOURCES) $(BSP_SOURCES) $(HOST_TRANSPORT_SRC) -o $@

.PHONY: protocol-conformance-host
protocol-conformance-host: $(HOST_TRANSPORT_BIN)
