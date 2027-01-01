CXX ?= g++
TARGET := rescue
COLLECTOR_TARGET := rescue-collector
SYSTEMD_UPGRADE_TARGET = $(BUILD_DIR)/rescue-systemd-upgrade

SRC_DIR := src
INCLUDE_DIR := include
BUILD_DIR := build
DEFAULT_CONFIG_HEADER := $(BUILD_DIR)/generated/rescue/default_config_text.hpp

RESCUE_SOURCES := $(shell find $(SRC_DIR) -name '*.cpp' ! -name 'collector_main.cpp' ! -name 'systemd_upgrade_main.cpp' -print | sort)
RESCUE_OBJECTS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(RESCUE_SOURCES))
COLLECTOR_SOURCES := src/collector_main.cpp src/collector_protocol.cpp src/memory_maps.cpp src/process_events.cpp src/network_events.cpp src/conntrack_events.cpp src/resource_meter_inventory.cpp src/runtime.cpp src/types.cpp src/util.cpp \
	$(shell find src/collectors -name '*.cpp' -print | sort)
COLLECTOR_OBJECTS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(COLLECTOR_SOURCES))
DEPENDENCIES := $(sort $(RESCUE_OBJECTS:.o=.d) $(COLLECTOR_OBJECTS:.o=.d))

PARSER_TEST := $(BUILD_DIR)/test-parsers
OBSERVATION_TEST := $(BUILD_DIR)/test-observation
CONFIG_TEST := $(BUILD_DIR)/test-config
OPTIONS_TEST := $(BUILD_DIR)/test-options
BASELINE_TEST := $(BUILD_DIR)/test-baseline
COLLECTOR_PROTOCOL_TEST := $(BUILD_DIR)/test-collector-protocol
PROCESS_EVENTS_TEST := $(BUILD_DIR)/test-process-events
PROCESS_RECONCILIATION_TEST := $(BUILD_DIR)/test-process-reconciliation
NETWORK_ATTRIBUTION_TEST := $(BUILD_DIR)/test-network-attribution
PERSISTENCE_TEST := $(BUILD_DIR)/test-persistence
PERSISTENCE_SEMANTICS_TEST := $(BUILD_DIR)/test-persistence-semantics
NETWORK_EVENTS_TEST := $(BUILD_DIR)/test-network-events
EVIDENCE_TEST := $(BUILD_DIR)/test-evidence
CORRELATION_TEST := $(BUILD_DIR)/test-correlation
CORRELATION_REPLAY_TEST := $(BUILD_DIR)/test-correlation-replay
BASELINE_DIFF_TEST := $(BUILD_DIR)/test-baseline-diff
INOTIFY_WATCHER_TEST := $(BUILD_DIR)/test-inotify-watcher
PACKAGE_INTEGRITY_TEST := $(BUILD_DIR)/test-package-integrity
OBSERVATION_ARCHIVE_TEST := $(BUILD_DIR)/test-observation-archive
WATCH_SESSION_TEST := $(BUILD_DIR)/test-watch-session
MEMORY_MAPS_TEST := $(BUILD_DIR)/test-memory-maps
INVESTIGATION_TEST := $(BUILD_DIR)/test-investigation
EVIDENCE_INDEX_TEST := $(BUILD_DIR)/test-evidence-index
FINALIZED_INVESTIGATION_TEST := $(BUILD_DIR)/test-finalized-investigation
SYSTEMD_INTEGRITY_TEST := $(BUILD_DIR)/test-systemd-integrity
BETA_STABILITY_CONTRACT_TEST := $(BUILD_DIR)/test-beta-stability-contract
EVIDENCE_INDEX_LARGE_TEST := $(BUILD_DIR)/test-evidence-index-large
COVERAGE_TEST := $(BUILD_DIR)/test-coverage
COVERAGE_CHALLENGE_TEST := $(BUILD_DIR)/test-coverage-challenge
PROOF_CAPSULE_TEST := $(BUILD_DIR)/test-proof-capsule
TRUST_POSTURE_TEST := $(BUILD_DIR)/test-trust-posture
EXECUTABLE_IDENTITY_TEST := $(BUILD_DIR)/test-executable-identity
UI_HELP_TEST := $(BUILD_DIR)/test-ui-help
TEMPORAL_GRAPH_TEST := $(BUILD_DIR)/test-temporal-graph
PERSISTENCE_COHERENCE_TEST := $(BUILD_DIR)/test-persistence-coherence
SOCKET_OWNERSHIP_TEST := $(BUILD_DIR)/test-socket-ownership
PERSISTENCE_COHERENCE_LIVE_TEST := $(BUILD_DIR)/test-persistence-coherence-live
EXECUTABLE_MEMORY_PROVENANCE_TEST := $(BUILD_DIR)/test-executable-memory-provenance
EXECUTION_PROVENANCE_EPOCH_TEST := $(BUILD_DIR)/test-execution-provenance-epoch
SENSOR_PRINCIPAL_TEST := $(BUILD_DIR)/test-sensor-principal
PERSISTENCE_SURFACE_COVERAGE_TEST := $(BUILD_DIR)/test-persistence-surface-coverage
RESOURCE_METER_INVENTORY_TEST := $(BUILD_DIR)/test-resource-meter-inventory
BOUNDED_NEGATIVE_CLAIM_TEST := $(BUILD_DIR)/test-bounded-negative-claim
EFFECT_OBLIGATION_LEDGER_TEST := $(BUILD_DIR)/test-effect-obligation-ledger
ASSESSMENT_VALIDITY_TEST := $(BUILD_DIR)/test-assessment-validity
BASELINE_CAPTURE_TEST := $(BUILD_DIR)/test-baseline-capture
FILE_FINGERPRINT_TEST := $(BUILD_DIR)/test-file-fingerprint
BASELINE_FIXTURE_HELPER := $(BUILD_DIR)/make-baseline-fixture
TEST_TARGETS := $(PARSER_TEST) $(OBSERVATION_TEST) $(CONFIG_TEST) $(OPTIONS_TEST) $(BASELINE_TEST) $(COLLECTOR_PROTOCOL_TEST) $(PROCESS_EVENTS_TEST) $(PROCESS_RECONCILIATION_TEST) $(NETWORK_ATTRIBUTION_TEST) $(PERSISTENCE_TEST) $(PERSISTENCE_SEMANTICS_TEST) $(NETWORK_EVENTS_TEST) $(EVIDENCE_TEST) $(CORRELATION_TEST) $(CORRELATION_REPLAY_TEST) $(BASELINE_DIFF_TEST) $(INOTIFY_WATCHER_TEST) $(PACKAGE_INTEGRITY_TEST) $(OBSERVATION_ARCHIVE_TEST) $(WATCH_SESSION_TEST) $(MEMORY_MAPS_TEST) $(INVESTIGATION_TEST) $(EVIDENCE_INDEX_TEST) $(FINALIZED_INVESTIGATION_TEST) $(SYSTEMD_INTEGRITY_TEST) $(BETA_STABILITY_CONTRACT_TEST) $(COVERAGE_TEST) $(COVERAGE_CHALLENGE_TEST) $(PROOF_CAPSULE_TEST) $(TRUST_POSTURE_TEST) $(EXECUTABLE_IDENTITY_TEST) $(UI_HELP_TEST) $(TEMPORAL_GRAPH_TEST) $(PERSISTENCE_COHERENCE_TEST) $(SOCKET_OWNERSHIP_TEST) $(EXECUTABLE_MEMORY_PROVENANCE_TEST) $(EXECUTION_PROVENANCE_EPOCH_TEST) $(SENSOR_PRINCIPAL_TEST) $(PERSISTENCE_SURFACE_COVERAGE_TEST) $(RESOURCE_METER_INVENTORY_TEST) $(BOUNDED_NEGATIVE_CLAIM_TEST) $(EFFECT_OBLIGATION_LEDGER_TEST) $(ASSESSMENT_VALIDITY_TEST) $(BASELINE_CAPTURE_TEST) $(FILE_FINGERPRINT_TEST)

PARSER_TEST_OBJECTS := $(BUILD_DIR)/tests/test_parsers.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/collectors/process_collector.o \
	$(BUILD_DIR)/src/collectors/network_collector.o \
	$(BUILD_DIR)/src/collectors/integrity_collector.o \
	$(BUILD_DIR)/src/collectors/metrics_collector.o \
	$(BUILD_DIR)/src/collectors/persistence_collector.o

OBSERVATION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_observation.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/observation.o

CONFIG_TEST_OBJECTS := $(BUILD_DIR)/tests/test_config.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/config.o

OPTIONS_TEST_OBJECTS := $(BUILD_DIR)/tests/test_options.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/config.o \
	$(BUILD_DIR)/src/options.o $(BUILD_DIR)/src/operator_defaults.o

BASELINE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_baseline.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/baseline.o

BASELINE_FIXTURE_HELPER_OBJECTS := $(BUILD_DIR)/tests/make_baseline_fixture.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/baseline.o

COLLECTOR_PROTOCOL_TEST_OBJECTS := $(BUILD_DIR)/tests/test_collector_protocol.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/runtime.o \
	$(BUILD_DIR)/src/collector_protocol.o $(BUILD_DIR)/src/memory_maps.o $(BUILD_DIR)/src/process_events.o $(BUILD_DIR)/src/network_events.o $(BUILD_DIR)/src/conntrack_events.o $(BUILD_DIR)/src/resource_meter_inventory.o \
	$(BUILD_DIR)/src/collectors/process_collector.o \
	$(BUILD_DIR)/src/collectors/network_collector.o \
	$(BUILD_DIR)/src/collectors/integrity_collector.o \
	$(BUILD_DIR)/src/collectors/metrics_collector.o \
	$(BUILD_DIR)/src/collectors/persistence_collector.o

PROCESS_EVENTS_TEST_OBJECTS := $(BUILD_DIR)/tests/test_process_events.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/process_events.o $(BUILD_DIR)/src/collectors/process_collector.o

PROCESS_RECONCILIATION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_process_reconciliation.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/process_events.o $(BUILD_DIR)/src/process_reconciliation.o \
	$(BUILD_DIR)/src/collectors/process_collector.o

NETWORK_ATTRIBUTION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_network_attribution.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/collectors/process_collector.o \
	$(BUILD_DIR)/src/collectors/network_collector.o $(BUILD_DIR)/src/socket_ownership.o


PERSISTENCE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_persistence.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/collectors/persistence_collector.o

PERSISTENCE_SEMANTICS_TEST_OBJECTS := $(BUILD_DIR)/tests/test_persistence_semantics.o \
	$(BUILD_DIR)/src/persistence_semantics.o

NETWORK_EVENTS_TEST_OBJECTS := $(BUILD_DIR)/tests/test_network_events.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/network_events.o $(BUILD_DIR)/src/conntrack_events.o \
	$(BUILD_DIR)/src/collectors/process_collector.o $(BUILD_DIR)/src/collectors/network_collector.o

EVIDENCE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_evidence.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/evidence.o

CORRELATION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_correlation.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/correlation_engine.o

CORRELATION_REPLAY_TEST_OBJECTS := $(BUILD_DIR)/tests/test_correlation_replay.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/correlation_engine.o

BASELINE_DIFF_TEST_OBJECTS := $(BUILD_DIR)/tests/test_baseline_diff.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/baseline_diff.o

INOTIFY_WATCHER_TEST_OBJECTS := $(BUILD_DIR)/tests/test_inotify_watcher.o \
	$(BUILD_DIR)/src/inotify_watcher.o

PACKAGE_INTEGRITY_TEST_OBJECTS := $(BUILD_DIR)/tests/test_package_integrity.o \
	$(BUILD_DIR)/src/types.o

OBSERVATION_ARCHIVE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_observation_archive.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/observation_archive.o $(BUILD_DIR)/src/archive_verify.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/baseline.o

WATCH_SESSION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_watch_session.o \
	$(filter-out $(BUILD_DIR)/src/main.o,$(RESCUE_OBJECTS))

MEMORY_MAPS_TEST_OBJECTS := $(BUILD_DIR)/tests/test_memory_maps.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/memory_maps.o \
	$(BUILD_DIR)/src/collectors/process_collector.o

INVESTIGATION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_investigation.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/memory_maps.o $(BUILD_DIR)/src/investigation.o \
	$(BUILD_DIR)/src/collectors/process_collector.o

EVIDENCE_INDEX_TEST_OBJECTS := $(BUILD_DIR)/tests/test_evidence_index.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/evidence.o $(BUILD_DIR)/src/evidence_index.o \
	$(BUILD_DIR)/src/observation_archive.o

FINALIZED_INVESTIGATION_TEST_OBJECTS := $(BUILD_DIR)/tests/test_finalized_investigation.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/observation_archive.o $(BUILD_DIR)/src/archive_verify.o \
	$(BUILD_DIR)/src/finalized_investigation.o $(BUILD_DIR)/src/investigation.o \
	$(BUILD_DIR)/src/memory_maps.o $(BUILD_DIR)/src/correlation_engine.o \
	$(BUILD_DIR)/src/collectors/process_collector.o

SYSTEMD_INTEGRITY_TEST_OBJECTS := $(BUILD_DIR)/tests/test_systemd_integrity.o \
	$(BUILD_DIR)/src/systemd_integrity.o

BETA_STABILITY_CONTRACT_TEST_OBJECTS := $(BUILD_DIR)/tests/test_beta_stability_contract.o

SYSTEMD_UPGRADE_OBJECTS := $(BUILD_DIR)/src/systemd_upgrade_main.o \
	$(BUILD_DIR)/src/systemd_integrity.o

EVIDENCE_INDEX_LARGE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_evidence_index_large.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/evidence.o $(BUILD_DIR)/src/evidence_index.o \
	$(BUILD_DIR)/src/observation_archive.o

COVERAGE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_coverage.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/observation_archive.o $(BUILD_DIR)/src/archive_verify.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/coverage.o

COVERAGE_CHALLENGE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_coverage_challenge.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o \
	$(BUILD_DIR)/src/collectors/process_collector.o $(BUILD_DIR)/src/coverage_challenge.o

PROOF_CAPSULE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_proof_capsule.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/observation_archive.o $(BUILD_DIR)/src/archive_verify.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/coverage.o $(BUILD_DIR)/src/evidence.o \
	$(BUILD_DIR)/src/evidence_index.o $(BUILD_DIR)/src/proof_capsule.o \
	$(BUILD_DIR)/src/trust_posture.o $(BUILD_DIR)/src/systemd_integrity.o

TRUST_POSTURE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_trust_posture.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/observation.o \
	$(BUILD_DIR)/src/observation_archive.o $(BUILD_DIR)/src/archive_verify.o \
	$(BUILD_DIR)/src/baseline.o $(BUILD_DIR)/src/coverage.o \
	$(BUILD_DIR)/src/trust_posture.o $(BUILD_DIR)/src/systemd_integrity.o

EXECUTABLE_IDENTITY_TEST_OBJECTS := $(BUILD_DIR)/tests/test_executable_identity.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/executable_identity.o

UI_HELP_TEST_OBJECTS := $(BUILD_DIR)/tests/test_ui_help.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/ui_help.o

TEMPORAL_GRAPH_TEST_OBJECTS := $(BUILD_DIR)/tests/test_temporal_graph.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/executable_identity.o \
	$(BUILD_DIR)/src/temporal_graph.o

PERSISTENCE_COHERENCE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_persistence_coherence.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/executable_identity.o \
	$(BUILD_DIR)/src/persistence_coherence.o

SOCKET_OWNERSHIP_TEST_OBJECTS := $(BUILD_DIR)/tests/test_socket_ownership.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/socket_ownership.o \
	$(BUILD_DIR)/src/socket_object_continuity.o

EXECUTABLE_MEMORY_PROVENANCE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_executable_memory_provenance.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/memory_maps.o \
	$(BUILD_DIR)/src/executable_identity.o $(BUILD_DIR)/src/executable_memory_provenance.o

EXECUTION_PROVENANCE_EPOCH_TEST_OBJECTS := $(BUILD_DIR)/tests/test_execution_provenance_epoch.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/memory_maps.o \
	$(BUILD_DIR)/src/executable_identity.o $(BUILD_DIR)/src/executable_memory_provenance.o \
	$(BUILD_DIR)/src/execution_provenance_epoch.o

SENSOR_PRINCIPAL_TEST_OBJECTS := $(BUILD_DIR)/tests/test_sensor_principal.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/sensor_principal.o \
	$(BUILD_DIR)/src/collectors/process_collector.o

PERSISTENCE_SURFACE_COVERAGE_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_persistence_surface_coverage.o \
	$(BUILD_DIR)/src/persistence_surface_coverage.o

RESOURCE_METER_INVENTORY_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_resource_meter_inventory.o \
	$(BUILD_DIR)/src/resource_meter_inventory.o $(BUILD_DIR)/src/util.o

BOUNDED_NEGATIVE_CLAIM_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_bounded_negative_claim.o \
	$(BUILD_DIR)/src/bounded_negative_claim.o

EFFECT_OBLIGATION_LEDGER_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_effect_obligation_ledger.o \
	$(BUILD_DIR)/src/effect_obligation_ledger.o

ASSESSMENT_VALIDITY_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_assessment_validity.o \
	$(BUILD_DIR)/src/assessment_validity.o

BASELINE_CAPTURE_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_baseline_capture.o \
	$(BUILD_DIR)/src/baseline_capture.o

FILE_FINGERPRINT_TEST_OBJECTS := \
	$(BUILD_DIR)/tests/test_file_fingerprint.o \
	$(BUILD_DIR)/src/util.o

PERSISTENCE_COHERENCE_LIVE_TEST_OBJECTS := $(BUILD_DIR)/tests/test_persistence_coherence_live.o \
	$(BUILD_DIR)/src/types.o $(BUILD_DIR)/src/util.o $(BUILD_DIR)/src/memory_maps.o \
	$(BUILD_DIR)/src/executable_identity.o $(BUILD_DIR)/src/persistence_coherence.o \
	$(BUILD_DIR)/src/collectors/process_collector.o

NCURSES_CFLAGS := $(shell pkg-config --cflags ncursesw 2>/dev/null)
NCURSES_LIBS := $(shell pkg-config --libs ncursesw 2>/dev/null)
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null)
ZLIB_CFLAGS := $(shell pkg-config --cflags zlib 2>/dev/null)
ZLIB_LIBS := $(shell pkg-config --libs zlib 2>/dev/null)
PIPEWIRE_AVAILABLE ?= $(shell pkg-config --exists libpipewire-0.3 2>/dev/null && echo 1 || echo 0)
# PipeWire/SPA public headers intentionally use GNU C extensions and implementation
# conversions that are valid for the upstream C API but are not RESCUE-owned C++
# diagnostics. Keep all RESCUE code under the global fatal-warning policy while
# classifying only pkg-config's PipeWire include directories as system headers.
PIPEWIRE_INCLUDE_CFLAGS ?= $(if $(filter 1,$(PIPEWIRE_AVAILABLE)),$(patsubst -I%,-isystem %,$(shell pkg-config --cflags-only-I libpipewire-0.3 2>/dev/null)),)
PIPEWIRE_OTHER_CFLAGS ?= $(if $(filter 1,$(PIPEWIRE_AVAILABLE)),$(shell pkg-config --cflags-only-other libpipewire-0.3 2>/dev/null),)
PIPEWIRE_CFLAGS ?= $(PIPEWIRE_INCLUDE_CFLAGS) $(PIPEWIRE_OTHER_CFLAGS)
PIPEWIRE_LIBS ?= $(if $(filter 1,$(PIPEWIRE_AVAILABLE)),$(shell pkg-config --libs libpipewire-0.3 2>/dev/null),)
PIPEWIRE_CPPFLAG := -DRESCUE_HAVE_PIPEWIRE=$(PIPEWIRE_AVAILABLE)

CPPFLAGS ?= -I$(INCLUDE_DIR) $(NCURSES_CFLAGS) $(OPENSSL_CFLAGS) $(ZLIB_CFLAGS) $(PIPEWIRE_CFLAGS)
CPPFLAGS += $(PIPEWIRE_CPPFLAG)
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow \
	-D_XOPEN_SOURCE_EXTENDED -MMD -MP -Werror
LDFLAGS ?=

# Rescue 0.7.16 production-binary hardening contract.  Keep this narrowly bound
# to the two shipped attack-surface executables rather than silently changing
# every helper/test link product.  Optional code-generation mitigations are
# enabled only when the active compiler accepts them.
define rescue_supported_cxx_flag
$(strip $(shell printf 'int main() { return 0; }\n' | $(CXX) $(1) -x c++ -c -o /dev/null - >/dev/null 2>&1 && printf '%s' '$(1)'))
endef
PRODUCTION_CPPFLAGS := -D_FORTIFY_SOURCE=3
PRODUCTION_CXXFLAGS := -fstack-protector-strong -fPIE
PRODUCTION_STACK_CLASH_FLAG := $(call rescue_supported_cxx_flag,-fstack-clash-protection)
PRODUCTION_CONTROL_FLOW_FLAG := $(call rescue_supported_cxx_flag,-fcf-protection=full)
PRODUCTION_CXXFLAGS += $(PRODUCTION_STACK_CLASH_FLAG) $(PRODUCTION_CONTROL_FLOW_FLAG)
PRODUCTION_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
PRODUCTION_ELF_CF_ARG := $(if $(PRODUCTION_CONTROL_FLOW_FLAG),--require-cf-protection,)

$(sort $(RESCUE_OBJECTS) $(COLLECTOR_OBJECTS)): override CPPFLAGS += $(PRODUCTION_CPPFLAGS)
$(sort $(RESCUE_OBJECTS) $(COLLECTOR_OBJECTS)): override CXXFLAGS += $(PRODUCTION_CXXFLAGS)

LDLIBS ?= $(if $(NCURSES_LIBS),$(NCURSES_LIBS),-lncursesw) \
	$(if $(OPENSSL_LIBS),$(OPENSSL_LIBS),-lssl -lcrypto) \
	$(if $(ZLIB_LIBS),$(ZLIB_LIBS),-lz) $(PIPEWIRE_LIBS)
TEST_LDLIBS := $(if $(OPENSSL_LIBS),$(OPENSSL_LIBS),-lssl -lcrypto) $(if $(ZLIB_LIBS),$(ZLIB_LIBS),-lz)

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SYSCONFDIR ?= /etc/rescue
SYSTEMDUNITDIR ?= /usr/lib/systemd/system
TMPFILESDIR ?= /usr/lib/tmpfiles.d
RUNDIR ?= /run/rescue
SYSTEMCTL ?= systemctl
RELEASE_VERSION := $(strip $(shell cat VERSION 2>/dev/null))

# Normal builds favor concise operator-facing progress.  V=2 restores GNU Make's
# traditional command echoing so the exact compiler/linker invocation remains
# available for debugging without maintaining a second build path.
V ?= 0
BUILD_PROGRESS_OBJECTS := $(RESCUE_OBJECTS) $(filter-out $(RESCUE_OBJECTS),$(COLLECTOR_OBJECTS))
BUILD_PROGRESS_TOTAL := $(words $(BUILD_PROGRESS_OBJECTS))
BUILD_PROGRESS_NUMBERS := $(shell seq 1 $(BUILD_PROGRESS_TOTAL))
$(foreach n,$(BUILD_PROGRESS_NUMBERS),$(eval $(word $(n),$(BUILD_PROGRESS_OBJECTS)): RESCUE_PROGRESS_INDEX := $(n)))

ifeq ($(V),2)
define rescue_build_step
$(3)
endef
else
define rescue_build_step
@set -eu; \
index='$(1)'; label='$(2)'; total='$(BUILD_PROGRESS_TOTAL)'; \
if [ "$$index" = "--" ]; then pct='--'; else pct=$$((index * 100 / total)); fi; \
log=$$(mktemp "$${TMPDIR:-/tmp}/rescue-build.XXXXXX"); pid=''; \
cleanup() { rm -f "$$log"; }; \
interrupt() { if [ -n "$$pid" ]; then kill "$$pid" 2>/dev/null || true; fi; cleanup; exit 130; }; \
trap cleanup EXIT; trap interrupt HUP INT TERM; \
if [ -t 1 ] && [ "$${TERM:-dumb}" != 'dumb' ] && [ -z "$${NO_COLOR:-}" ]; then \
  cyan=$$(printf '\033[1;36m'); green=$$(printf '\033[1;32m'); yellow=$$(printf '\033[1;33m'); red=$$(printf '\033[1;31m'); reset=$$(printf '\033[0m'); \
else cyan=''; green=''; yellow=''; red=''; reset=''; fi; \
( $(3) ) >"$$log" 2>&1 & pid=$$!; \
if [ -t 1 ]; then \
  i=0; \
  while kill -0 "$$pid" 2>/dev/null; do \
    case $$((i % 4)) in 0) frame='|' ;; 1) frame='/' ;; 2) frame='—' ;; 3) frame='\' ;; esac; \
    printf '\r%b[%3s%%]%b %s %b%s%b' "$$cyan" "$$pct" "$$reset" "$$label" "$$yellow" "$$frame" "$$reset"; \
    i=$$((i + 1)); sleep 0.10; \
  done; \
fi; \
set +e; wait "$$pid"; rc=$$?; set -e; pid=''; \
if [ "$$rc" -ne 0 ]; then \
  if [ -t 1 ]; then printf '\r\033[K'; fi; \
  cat "$$log" >&2; \
  printf '%b[%3s%%] FAILED%b %s\n' "$$red" "$$pct" "$$reset" "$$label" >&2; \
  printf '%s\n' "Command: $(3)" >&2; \
  exit "$$rc"; \
fi; \
if [ -s "$$log" ]; then if [ -t 1 ]; then printf '\r\033[K'; fi; cat "$$log"; fi; \
if [ -t 1 ]; then printf '\r\033[K'; fi; \
printf '%b[%3s%%]%b %s %bOK%b\n' "$$cyan" "$$pct" "$$reset" "$$label" "$$green" "$$reset"
endef
endif

.PHONY: all clean debug sanitize strict audit documentation-consistency-test configuration-consistency-test collector-sandbox-policy-test collector-sandbox-runtime-test install-check systemd-upgrade-integration-test release-readiness-test release-check package-check install uninstall test verify-install repair-systemd systemd-upgrade-test integration-test evidence-rotation-test baseline-review-test baseline-collector-lease-test collector-integration-test collector-lifecycle-test fragmented-collector-test collector-availability-test doctor-test collector-restart-test watch-resume-test memory-map-integration-test persistence-coherence-integration-test investigation-test evidence-index-large-test coverage-integration-test coverage-challenge-integration-test coverage-calibration-integration-test proof-capsule-integration-test trust-posture-integration-test bounded-negative-claim-integration-test effect-obligation-integration-test unexpected-listener-integration-test unexpected-kernel-module-integration-test critical-file-integrity-integration-test build-progress-integration-test build-progress-self-test build-progress-failure-self-test soak-test check tree

all: $(TARGET) $(COLLECTOR_TARGET)

$(TARGET): $(RESCUE_OBJECTS)
	$(call rescue_build_step,$(words $(RESCUE_OBJECTS)),Linking $@,$(CXX) $(RESCUE_OBJECTS) $(LDFLAGS) $(PRODUCTION_LDFLAGS) $(LDLIBS) -o $@)

$(SYSTEMD_UPGRADE_TARGET): $(SYSTEMD_UPGRADE_OBJECTS)
	$(call rescue_build_step,--,Linking $@,$(CXX) $(SYSTEMD_UPGRADE_OBJECTS) $(LDFLAGS) -o $@)

$(COLLECTOR_TARGET): $(COLLECTOR_OBJECTS)
	$(call rescue_build_step,$(BUILD_PROGRESS_TOTAL),Linking $@,$(CXX) $(COLLECTOR_OBJECTS) $(LDFLAGS) $(PRODUCTION_LDFLAGS) $(TEST_LDLIBS) -o $@)

$(DEFAULT_CONFIG_HEADER): rescue.conf.example tools/embed_default_config.py
	@mkdir -p $(dir $@)
	python3 tools/embed_default_config.py rescue.conf.example $@

$(BUILD_DIR)/src/config.o: $(DEFAULT_CONFIG_HEADER)
$(BUILD_DIR)/src/config.o: override CPPFLAGS += -I$(BUILD_DIR)/generated

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(call rescue_build_step,$(if $(RESCUE_PROGRESS_INDEX),$(RESCUE_PROGRESS_INDEX),--),Compiling $<,$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@)

build-progress-self-test:
	$(call rescue_build_step,1,Compiling build-progress self-test,sleep 0.45)

build-progress-failure-self-test:
	$(call rescue_build_step,1,Compiling build-progress failure self-test,false)

build-progress-integration-test:
	python3 tests/integration_build_progress.py

$(PARSER_TEST): $(PARSER_TEST_OBJECTS)
	$(CXX) $(PARSER_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(OBSERVATION_TEST): $(OBSERVATION_TEST_OBJECTS)
	$(CXX) $(OBSERVATION_TEST_OBJECTS) $(LDFLAGS) -o $@
$(CONFIG_TEST): $(CONFIG_TEST_OBJECTS)
	$(CXX) $(CONFIG_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(OPTIONS_TEST): $(OPTIONS_TEST_OBJECTS)
	$(CXX) $(OPTIONS_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(BASELINE_TEST): $(BASELINE_TEST_OBJECTS)
	$(CXX) $(BASELINE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(BASELINE_FIXTURE_HELPER): $(BASELINE_FIXTURE_HELPER_OBJECTS)
	$(CXX) $(BASELINE_FIXTURE_HELPER_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(COLLECTOR_PROTOCOL_TEST): $(COLLECTOR_PROTOCOL_TEST_OBJECTS)
	$(CXX) $(COLLECTOR_PROTOCOL_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PROCESS_EVENTS_TEST): $(PROCESS_EVENTS_TEST_OBJECTS)
	$(CXX) $(PROCESS_EVENTS_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PROCESS_RECONCILIATION_TEST): $(PROCESS_RECONCILIATION_TEST_OBJECTS)
	$(CXX) $(PROCESS_RECONCILIATION_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(NETWORK_ATTRIBUTION_TEST): $(NETWORK_ATTRIBUTION_TEST_OBJECTS)
	$(CXX) $(NETWORK_ATTRIBUTION_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PERSISTENCE_TEST): $(PERSISTENCE_TEST_OBJECTS)
	$(CXX) $(PERSISTENCE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PERSISTENCE_SEMANTICS_TEST): $(PERSISTENCE_SEMANTICS_TEST_OBJECTS)
	$(CXX) $(PERSISTENCE_SEMANTICS_TEST_OBJECTS) $(LDFLAGS) -o $@
$(NETWORK_EVENTS_TEST): $(NETWORK_EVENTS_TEST_OBJECTS)
	$(CXX) $(NETWORK_EVENTS_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(EVIDENCE_TEST): $(EVIDENCE_TEST_OBJECTS)
	$(CXX) $(EVIDENCE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(CORRELATION_TEST): $(CORRELATION_TEST_OBJECTS)
	$(CXX) $(CORRELATION_TEST_OBJECTS) $(LDFLAGS) -o $@
$(CORRELATION_REPLAY_TEST): $(CORRELATION_REPLAY_TEST_OBJECTS)
	$(CXX) $(CORRELATION_REPLAY_TEST_OBJECTS) $(LDFLAGS) -o $@
$(BASELINE_DIFF_TEST): $(BASELINE_DIFF_TEST_OBJECTS)
	$(CXX) $(BASELINE_DIFF_TEST_OBJECTS) $(LDFLAGS) -o $@
$(INOTIFY_WATCHER_TEST): $(INOTIFY_WATCHER_TEST_OBJECTS)
	$(CXX) $(INOTIFY_WATCHER_TEST_OBJECTS) $(LDFLAGS) -o $@
$(PACKAGE_INTEGRITY_TEST): $(PACKAGE_INTEGRITY_TEST_OBJECTS)
	$(CXX) $(PACKAGE_INTEGRITY_TEST_OBJECTS) $(LDFLAGS) -o $@
$(OBSERVATION_ARCHIVE_TEST): $(OBSERVATION_ARCHIVE_TEST_OBJECTS)
	$(CXX) $(OBSERVATION_ARCHIVE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(WATCH_SESSION_TEST): $(WATCH_SESSION_TEST_OBJECTS)
	$(CXX) $(WATCH_SESSION_TEST_OBJECTS) $(LDFLAGS) $(LDLIBS) -o $@
$(MEMORY_MAPS_TEST): $(MEMORY_MAPS_TEST_OBJECTS)
	$(CXX) $(MEMORY_MAPS_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(INVESTIGATION_TEST): $(INVESTIGATION_TEST_OBJECTS)
	$(CXX) $(INVESTIGATION_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(EVIDENCE_INDEX_TEST): $(EVIDENCE_INDEX_TEST_OBJECTS)
	$(CXX) $(EVIDENCE_INDEX_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(FINALIZED_INVESTIGATION_TEST): $(FINALIZED_INVESTIGATION_TEST_OBJECTS)
	$(CXX) $(FINALIZED_INVESTIGATION_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@

$(SYSTEMD_INTEGRITY_TEST): $(SYSTEMD_INTEGRITY_TEST_OBJECTS)
	$(CXX) $(SYSTEMD_INTEGRITY_TEST_OBJECTS) $(LDFLAGS) -o $@
$(BETA_STABILITY_CONTRACT_TEST): $(BETA_STABILITY_CONTRACT_TEST_OBJECTS)
	$(CXX) $(BETA_STABILITY_CONTRACT_TEST_OBJECTS) $(LDFLAGS) -o $@
$(EVIDENCE_INDEX_LARGE_TEST): $(EVIDENCE_INDEX_LARGE_TEST_OBJECTS)
	$(CXX) $(EVIDENCE_INDEX_LARGE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(COVERAGE_TEST): $(COVERAGE_TEST_OBJECTS)
	$(CXX) $(COVERAGE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(COVERAGE_CHALLENGE_TEST): $(COVERAGE_CHALLENGE_TEST_OBJECTS)
	$(CXX) $(COVERAGE_CHALLENGE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PROOF_CAPSULE_TEST): $(PROOF_CAPSULE_TEST_OBJECTS)
	$(CXX) $(PROOF_CAPSULE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(TRUST_POSTURE_TEST): $(TRUST_POSTURE_TEST_OBJECTS)
	$(CXX) $(TRUST_POSTURE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(EXECUTABLE_IDENTITY_TEST): $(EXECUTABLE_IDENTITY_TEST_OBJECTS)
	$(CXX) $(EXECUTABLE_IDENTITY_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(UI_HELP_TEST): $(UI_HELP_TEST_OBJECTS)
	$(CXX) $(UI_HELP_TEST_OBJECTS) $(LDFLAGS) -o $@
$(TEMPORAL_GRAPH_TEST): $(TEMPORAL_GRAPH_TEST_OBJECTS)
	$(CXX) $(TEMPORAL_GRAPH_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PERSISTENCE_COHERENCE_TEST): $(PERSISTENCE_COHERENCE_TEST_OBJECTS)
	$(CXX) $(PERSISTENCE_COHERENCE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(SOCKET_OWNERSHIP_TEST): $(SOCKET_OWNERSHIP_TEST_OBJECTS)
	$(CXX) $(SOCKET_OWNERSHIP_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(EXECUTABLE_MEMORY_PROVENANCE_TEST): $(EXECUTABLE_MEMORY_PROVENANCE_TEST_OBJECTS)
	$(CXX) $(EXECUTABLE_MEMORY_PROVENANCE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(EXECUTION_PROVENANCE_EPOCH_TEST): $(EXECUTION_PROVENANCE_EPOCH_TEST_OBJECTS)
	$(CXX) $(EXECUTION_PROVENANCE_EPOCH_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@

$(SENSOR_PRINCIPAL_TEST): $(SENSOR_PRINCIPAL_TEST_OBJECTS)
	$(CXX) $(SENSOR_PRINCIPAL_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PERSISTENCE_SURFACE_COVERAGE_TEST): $(PERSISTENCE_SURFACE_COVERAGE_TEST_OBJECTS)
	$(CXX) $(PERSISTENCE_SURFACE_COVERAGE_TEST_OBJECTS) $(LDFLAGS) -o $@
$(RESOURCE_METER_INVENTORY_TEST): $(RESOURCE_METER_INVENTORY_TEST_OBJECTS)
	$(CXX) $(RESOURCE_METER_INVENTORY_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(BOUNDED_NEGATIVE_CLAIM_TEST): $(BOUNDED_NEGATIVE_CLAIM_TEST_OBJECTS)
	$(CXX) $(BOUNDED_NEGATIVE_CLAIM_TEST_OBJECTS) $(LDFLAGS) -o $@
$(EFFECT_OBLIGATION_LEDGER_TEST): $(EFFECT_OBLIGATION_LEDGER_TEST_OBJECTS)
	$(CXX) $(EFFECT_OBLIGATION_LEDGER_TEST_OBJECTS) $(LDFLAGS) -o $@
$(ASSESSMENT_VALIDITY_TEST): $(ASSESSMENT_VALIDITY_TEST_OBJECTS)
	$(CXX) $(ASSESSMENT_VALIDITY_TEST_OBJECTS) $(LDFLAGS) -o $@
$(BASELINE_CAPTURE_TEST): $(BASELINE_CAPTURE_TEST_OBJECTS)
	$(CXX) $(BASELINE_CAPTURE_TEST_OBJECTS) $(LDFLAGS) -o $@
$(FILE_FINGERPRINT_TEST): $(FILE_FINGERPRINT_TEST_OBJECTS)
	$(CXX) $(FILE_FINGERPRINT_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@
$(PERSISTENCE_COHERENCE_LIVE_TEST): $(PERSISTENCE_COHERENCE_LIVE_TEST_OBJECTS)
	$(CXX) $(PERSISTENCE_COHERENCE_LIVE_TEST_OBJECTS) $(LDFLAGS) $(TEST_LDLIBS) -o $@

test: $(TEST_TARGETS)
	./$(PARSER_TEST)
	./$(OBSERVATION_TEST)
	./$(CONFIG_TEST)
	./$(OPTIONS_TEST)
	./$(BASELINE_TEST)
	./$(COLLECTOR_PROTOCOL_TEST)
	./$(PROCESS_EVENTS_TEST)
	./$(PROCESS_RECONCILIATION_TEST)
	./$(NETWORK_ATTRIBUTION_TEST)
	./$(PERSISTENCE_TEST)
	./$(PERSISTENCE_SEMANTICS_TEST)
	./$(NETWORK_EVENTS_TEST)
	./$(EVIDENCE_TEST)
	./$(CORRELATION_TEST)
	./$(CORRELATION_REPLAY_TEST)
	./$(BASELINE_DIFF_TEST)
	./$(INOTIFY_WATCHER_TEST)
	./$(PACKAGE_INTEGRITY_TEST)
	./$(OBSERVATION_ARCHIVE_TEST)
	./$(WATCH_SESSION_TEST)
	./$(MEMORY_MAPS_TEST)
	./$(INVESTIGATION_TEST)
	./$(EVIDENCE_INDEX_TEST)
	./$(FINALIZED_INVESTIGATION_TEST)
	./$(SYSTEMD_INTEGRITY_TEST)
	./$(BETA_STABILITY_CONTRACT_TEST)
	./$(COVERAGE_TEST)
	./$(COVERAGE_CHALLENGE_TEST)
	./$(PROOF_CAPSULE_TEST)
	./$(TRUST_POSTURE_TEST)
	./$(EXECUTABLE_IDENTITY_TEST)
	./$(UI_HELP_TEST)
	./$(TEMPORAL_GRAPH_TEST)
	./$(PERSISTENCE_COHERENCE_TEST)
	./$(SOCKET_OWNERSHIP_TEST)
	./$(EXECUTABLE_MEMORY_PROVENANCE_TEST)
	./$(EXECUTION_PROVENANCE_EPOCH_TEST)
	./$(SENSOR_PRINCIPAL_TEST)
	./$(PERSISTENCE_SURFACE_COVERAGE_TEST)
	./$(RESOURCE_METER_INVENTORY_TEST)
	./$(BOUNDED_NEGATIVE_CLAIM_TEST)
	./$(EFFECT_OBLIGATION_LEDGER_TEST)
	./$(ASSESSMENT_VALIDITY_TEST)
	./$(BASELINE_CAPTURE_TEST)
	./$(FILE_FINGERPRINT_TEST)

# A watch owns its runtime directory. Give each terminal test a private,
# short path so parallel jobs cannot see one another or a user's live watch.
WATCH_TEST_ENV = set -eu; runtime=$$(mktemp -d /tmp/rescue-ci.XXXXXXXX); \
    trap 'rm -rf "$$runtime"' EXIT; export XDG_RUNTIME_DIR="$$runtime";

integration-test: $(TARGET) $(BASELINE_FIXTURE_HELPER)
	$(WATCH_TEST_ENV) python3 tests/integration_terminal.py ./$(TARGET)

evidence-rotation-test: $(TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_evidence_rotation.py ./$(TARGET)

baseline-review-test: $(TARGET) $(BASELINE_FIXTURE_HELPER)
	python3 tests/integration_baseline_review.py ./$(TARGET)

baseline-collector-lease-test: $(TARGET) $(COLLECTOR_TARGET)
	python3 tests/integration_baseline_collector_lease.py ./$(TARGET)

collector-integration-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_collector.py ./$(TARGET) ./$(COLLECTOR_TARGET)

collector-lifecycle-test: $(COLLECTOR_TARGET)
	python3 tests/integration_collector_lifecycle.py ./$(COLLECTOR_TARGET)

fragmented-collector-test: $(COLLECTOR_TARGET)
	python3 tests/integration_fragmented_collector.py ./$(COLLECTOR_TARGET)

collector-availability-test: $(COLLECTOR_TARGET)
	python3 tests/integration_collector_availability.py ./$(COLLECTOR_TARGET)

doctor-test: $(TARGET) $(COLLECTOR_TARGET) $(BASELINE_FIXTURE_HELPER)
	$(WATCH_TEST_ENV) python3 tests/integration_doctor.py ./$(TARGET) ./$(COLLECTOR_TARGET) ./$(BASELINE_FIXTURE_HELPER)

collector-restart-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_collector_restart.py ./$(TARGET) ./$(COLLECTOR_TARGET)

watch-resume-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_watch_resume.py ./$(TARGET) ./$(COLLECTOR_TARGET)

memory-map-integration-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_memory_maps.py ./$(TARGET) ./$(COLLECTOR_TARGET)

persistence-coherence-integration-test: $(PERSISTENCE_COHERENCE_LIVE_TEST)
	./$(PERSISTENCE_COHERENCE_LIVE_TEST)

investigation-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_investigation.py ./$(TARGET) ./$(COLLECTOR_TARGET)

coverage-integration-test: $(TARGET) $(COVERAGE_TEST)
	python3 tests/integration_coverage.py ./$(TARGET) ./$(COVERAGE_TEST)

coverage-challenge-integration-test: $(TARGET) $(BASELINE_FIXTURE_HELPER)
	$(WATCH_TEST_ENV) python3 tests/integration_coverage_challenge.py ./$(TARGET)

coverage-calibration-integration-test: $(TARGET) $(BASELINE_FIXTURE_HELPER)
	$(WATCH_TEST_ENV) python3 tests/integration_coverage_calibration.py ./$(TARGET)

proof-capsule-integration-test: $(TARGET) $(COVERAGE_TEST)
	python3 tests/integration_proof_capsule.py ./$(TARGET) ./$(COVERAGE_TEST)

trust-posture-integration-test: $(TARGET) $(TRUST_POSTURE_TEST)
	$(WATCH_TEST_ENV) python3 tests/integration_trust_posture.py ./$(TARGET) ./$(TRUST_POSTURE_TEST)

bounded-negative-claim-integration-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_bounded_negative_claim.py ./$(TARGET) ./$(COLLECTOR_TARGET)

effect-obligation-integration-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_effect_obligation_ledger.py ./$(TARGET) ./$(COLLECTOR_TARGET)

unexpected-listener-integration-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_unexpected_listener_obligation.py ./$(TARGET) ./$(COLLECTOR_TARGET)

unexpected-kernel-module-integration-test: $(TARGET) $(BASELINE_FIXTURE_HELPER)
	$(WATCH_TEST_ENV) python3 tests/integration_unexpected_kernel_module_obligation.py ./$(TARGET) ./$(COLLECTOR_TARGET)

critical-file-integrity-integration-test: $(TARGET) $(BASELINE_FIXTURE_HELPER)
	$(WATCH_TEST_ENV) python3 tests/integration_critical_file_integrity_obligation.py ./$(TARGET)

coverage-challenge-fortify-check:
	@mkdir -p $(BUILD_DIR)/fortify-check
	$(CXX) $(CPPFLAGS) -D_FORTIFY_SOURCE=3 $(CXXFLAGS) -Werror=unused-result -c src/coverage_challenge.cpp -o $(BUILD_DIR)/fortify-check/coverage_challenge.o
	@rm -f $(BUILD_DIR)/fortify-check/coverage_challenge.o
	@rmdir $(BUILD_DIR)/fortify-check 2>/dev/null || true

evidence-index-large-test: $(EVIDENCE_INDEX_LARGE_TEST)
	./$(EVIDENCE_INDEX_LARGE_TEST)

soak-test: $(TARGET) $(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) python3 tests/integration_soak.py ./$(TARGET) ./$(COLLECTOR_TARGET)

audit:
	python3 tests/audit_privileged_boundary.py

collector-sandbox-policy-test:
	python3 tests/test_collector_sandbox_policy.py packaging/systemd/rescue-collector.service
	python3 tests/integration_collector_sandbox_runtime.py --self-test
	@tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	sed 's|@BINDIR@/rescue-collector --idle-exit-ms 1000|/bin/true|g' packaging/systemd/rescue-collector.service > "$$tmp/rescue-collector.service"; \
	cp packaging/systemd/rescue-collector.socket "$$tmp/rescue-collector.socket"; \
	command -v systemd-analyze >/dev/null || { echo "ERROR: systemd-analyze is required for collector sandbox unit verification." >&2; exit 1; }; \
	TERM=dumb SYSTEMD_COLORS=0 systemd-analyze verify "$$tmp/rescue-collector.service" "$$tmp/rescue-collector.socket" >/dev/null
	@echo "Collector sandbox static/unit contract passed."

collector-sandbox-runtime-test:
	python3 tests/integration_collector_sandbox_runtime.py

check: documentation-consistency-test audit collector-sandbox-policy-test coverage-challenge-fortify-check all production-hardening-test configuration-consistency-test test systemd-upgrade-test systemd-upgrade-integration-test release-readiness-test integration-test evidence-rotation-test baseline-review-test baseline-collector-lease-test collector-integration-test collector-lifecycle-test fragmented-collector-test collector-availability-test doctor-test collector-restart-test watch-resume-test memory-map-integration-test persistence-coherence-integration-test investigation-test coverage-integration-test coverage-challenge-integration-test coverage-calibration-integration-test proof-capsule-integration-test trust-posture-integration-test bounded-negative-claim-integration-test effect-obligation-integration-test unexpected-listener-integration-test unexpected-kernel-module-integration-test critical-file-integrity-integration-test build-progress-integration-test evidence-index-large-test
	./$(TARGET) --help >/dev/null
	./$(TARGET) --dump-default-config >/dev/null
	./$(COLLECTOR_TARGET) --help >/dev/null
	@echo "Build, unit tests, configuration, terminal, and collector integration tests passed."

debug:
	$(MAKE) clean
	$(MAKE) CXXFLAGS='-std=c++17 -O0 -g3 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -D_XOPEN_SOURCE_EXTENDED -MMD -MP' all test

strict:
	$(MAKE) clean
	$(MAKE) -j5 CXXFLAGS='-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -D_XOPEN_SOURCE_EXTENDED -MMD -MP' check

sanitize:
	$(MAKE) clean
	$(MAKE) -j4 CXXFLAGS='-std=c++17 -O1 -g3 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -D_XOPEN_SOURCE_EXTENDED -MMD -MP -fno-omit-frame-pointer -fsanitize=address,undefined' LDFLAGS='-fsanitize=address,undefined' all $(TEST_TARGETS) \
	  $(BASELINE_FIXTURE_HELPER) $(PERSISTENCE_COHERENCE_LIVE_TEST)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' $(MAKE) CXXFLAGS='-std=c++17 -O1 -g3 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -D_XOPEN_SOURCE_EXTENDED -MMD -MP -fno-omit-frame-pointer -fsanitize=address,undefined' LDFLAGS='-fsanitize=address,undefined' test
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_terminal.py ./$(TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_evidence_rotation.py ./$(TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_baseline_review.py ./$(TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_collector.py ./$(TARGET) ./$(COLLECTOR_TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_collector_lifecycle.py ./$(COLLECTOR_TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_fragmented_collector.py ./$(COLLECTOR_TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_collector_availability.py ./$(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_doctor.py ./$(TARGET) ./$(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_collector_restart.py ./$(TARGET) ./$(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_watch_resume.py ./$(TARGET) ./$(COLLECTOR_TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_memory_maps.py ./$(TARGET) ./$(COLLECTOR_TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' ./$(PERSISTENCE_COHERENCE_LIVE_TEST)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_investigation.py ./$(TARGET) ./$(COLLECTOR_TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_coverage.py ./$(TARGET) ./$(COVERAGE_TEST)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_coverage_challenge.py ./$(TARGET)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_coverage_calibration.py ./$(TARGET)
	ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_proof_capsule.py ./$(TARGET) ./$(COVERAGE_TEST)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_trust_posture.py ./$(TARGET) ./$(TRUST_POSTURE_TEST)
	$(WATCH_TEST_ENV) ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' python3 tests/integration_unexpected_listener_obligation.py ./$(TARGET) ./$(COLLECTOR_TARGET)

documentation-consistency-test:
	python3 tests/check_documentation_consistency.py

configuration-consistency-test: $(TARGET)
	python3 tests/check_config_consistency.py ./$(TARGET)

production-hardening-test: all
	python3 tests/check_elf_hardening.py --require-fortify-on $(TARGET) $(PRODUCTION_ELF_CF_ARG) ./$(TARGET) ./$(COLLECTOR_TARGET)

package-check: documentation-consistency-test
	test -f LICENSE
	test -f CONTRIBUTING.md
	test -f BUILDING.md
	test -f SAVEPOINT.md
	test -f VALIDATION_RECORD_0.7.18.md
	test "$$(find . -maxdepth 1 -type f -name 'VALIDATION_RECORD_*.md' | wc -l)" -eq 1
	test -d docs/validation-history
	test -f docs/validation-history/VALIDATION_RECORD_0.7.17.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.17.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.16.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.15a.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.15a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.15.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.15.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.14.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.14.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.13.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.13.md
	test "$$(find docs/validation-history -maxdepth 1 -type f -name 'VALIDATION_RECORD_*.md' | wc -l)" -eq 70
	test -f docs/validation-history/VALIDATION_RECORD_0.7.12a.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.12a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.12.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.12.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.11.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.10.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.10.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.9.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.8.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.8.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.7.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.7.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.7b.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.7b.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.7a.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.7a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.4a.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.4a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.3.md
	test -f docs/validation-history/FIELD_REVIEW_0.7.4.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.2.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.1.md
	test -f docs/validation-history/VALIDATION_RECORD_0.7.md
	test -f docs/validation-history/VALIDATION_RECORD_0.6.1a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.6.1.md
	test -f docs/validation-history/VALIDATION_RECORD_0.6.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.9a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.9.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.8.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.7.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.6.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.5c.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.5b.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.5a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.5.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.4.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.2.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.1.md
	test -f docs/validation-history/VALIDATION_RECORD_0.5.md
	test -f docs/validation-history/VALIDATION_RECORD_0.4.5.md
	test -f docs/validation-history/VALIDATION_RECORD_0.4.4.md
	test -f docs/validation-history/VALIDATION_RECORD_0.4.3.md
	test -f docs/validation-history/VALIDATION_RECORD_0.4.2.md
	test -f docs/validation-history/VALIDATION_RECORD_0.4.1a.md
	test -f docs/validation-history/VALIDATION_RECORD_0.4.md
	test -f docs/validation-history/README.md
	test -f docs/beta2-tiered-retention-field-hardening.md
	test -f docs/beta2a-ring-eviction-accounting-hotfix.md
	test -f docs/rc1-finalized-archive-verification.md
	test -f docs/0.2-final-release-promotion.md
	test -f docs/alpha1-persistent-watch-resume.md
	test -f docs/alpha1a-pipe-handshake-portability-hotfix.md
	test -f docs/alpha1b-resume-eintr-redraw-hotfix.md
	test -f docs/alpha2-executable-memory-visibility.md
	test -f docs/alpha2a-memory-map-default-limit-hotfix.md
	test -f docs/alpha2b-jit-aware-memory-classification.md
	test -f docs/alpha3-investigation-drill-down.md
	test -f docs/alpha3a-detach-input-boundary-hotfix.md
	test -f docs/alpha4-rotating-evidence-checkpoints.md
	test -f docs/alpha5-content-aware-persistence-classification.md
	test -f docs/alpha6-finalized-investigation.md
	test -f docs/alpha6a-on-demand-collector-lifecycle.md
	test -f docs/alpha7-systemd-upgrade-integrity.md
	test -f docs/alpha8-correlation-noise-reduction.md
	test -f docs/alpha9-integrity-hardening.md
	test -f docs/beta1-stabilization-beta.md
	test -f docs/beta1a-runtime-directory-permissions-hotfix.md
	test -f docs/beta2-release-readiness.md
	test -f docs/beta3-executable-memory-context.md
	test -f docs/0.3-rc1-release-freeze.md
	test -f docs/0.3-final-release-promotion.md
	test -f docs/0.4-coverage-ledger-provable-answers.md
	test -f docs/0.4.1a-active-coverage-challenges.md
	test -f docs/0.4.2-claim-dependency-proof-capsules.md
	test -f docs/0.4.3-filesystem-challenge-robust-calibration.md
	test -f docs/0.4.4-trust-posture-sensor-epoch.md
	test -f include/rescue/systemd_integrity.hpp
	test -f src/systemd_integrity.cpp
	test -f src/systemd_upgrade_main.cpp
	test -f tests/test_systemd_integrity.cpp
	test -f tests/test_beta_stability_contract.cpp
	test -f tests/integration_systemd_upgrade.py
	test -f tests/integration_tmpfiles_runtime.py
	test -f tests/test_collector_sandbox_policy.py
	test -f tests/integration_collector_sandbox_runtime.py
	test -f tests/integration_release_readiness.py
	test -f packaging/systemd/rescue-collector.service
	test -f packaging/systemd/rescue-collector.socket
	test -f packaging/tmpfiles/rescue.conf
	test -f include/rescue/persistence_semantics.hpp
	test -f src/persistence_semantics.cpp
	test -f tests/test_persistence_semantics.cpp
	test -f include/rescue/memory_maps.hpp
	test -f src/memory_maps.cpp
	test -f tests/test_memory_maps.cpp
	test -f include/rescue/investigation.hpp
	test -f include/rescue/finalized_investigation.hpp
	test -f include/rescue/investigation_command.hpp
	test -f src/investigation.cpp
	test -f src/finalized_investigation.cpp
	test -f src/investigation_command.cpp
	test -f src/investigation_ui.cpp
	test -f tests/test_investigation.cpp
	test -f tests/test_finalized_investigation.cpp
	test -f tests/integration_investigation.py
	test -f include/rescue/coverage.hpp
	test -f include/rescue/coverage_command.hpp
	test -f src/coverage.cpp
	test -f src/coverage_command.cpp
	test -f tests/test_coverage.cpp
	test -f tests/integration_coverage.py
	test -f include/rescue/coverage_challenge.hpp
	test -f include/rescue/proof_capsule.hpp
	test -f src/coverage_challenge.cpp
	test -f src/proof_capsule.cpp
	test -f tests/integration_coverage_challenge.py
	test -f tests/integration_coverage_calibration.py
	test -f tests/integration_proof_capsule.py
	test -f tests/test_proof_capsule.cpp
	test -f include/rescue/trust_posture.hpp
	test -f src/trust_posture.cpp
	test -f tests/test_trust_posture.cpp
	test -f tests/integration_trust_posture.py
	test -f include/rescue/executable_identity.hpp
	test -f src/executable_identity.cpp
	test -f tests/test_executable_identity.cpp
	test -f include/rescue/ui_help.hpp
	test -f src/ui_help.cpp
	test -f tests/test_ui_help.cpp
	test -f docs/0.4.5-executable-identity-continuity.md
	test -f docs/0.5-temporal-consistency-graph.md
	test -f docs/0.5.1-persistence-transition-coherence.md
	test -f docs/0.5.2-process-socket-ownership-continuity.md
	test -f docs/0.5.3-executable-memory-provenance-continuity.md
	test -f include/rescue/executable_memory_provenance.hpp
	test -f src/executable_memory_provenance.cpp
	test -f tests/test_executable_memory_provenance.cpp
	test -f docs/0.5.4-execution-provenance-epoch.md
	test -f include/rescue/execution_provenance_epoch.hpp
	test -f src/execution_provenance_epoch.cpp
	test -f tests/test_execution_provenance_epoch.cpp
	test -f docs/0.5.5-sensor-to-principal-continuity.md
	test -f docs/0.5.5a-build-portability-hotfix.md
	test -f docs/0.5.5b-pipewire-system-header-hotfix.md
	test -f docs/0.5.5c-epoch-local-memory-coverage-hotfix.md
	test -f docs/0.5.6-evidence-integrity-edge-case-hardening.md
	test -f docs/0.5.7-provenance-bound-proof-capsules.md
	test -f docs/0.5.8-stable-socket-object-continuity.md
	test -f docs/0.5.9-persistence-surface-coverage-ledger.md
	test -f docs/0.5.9a-persistence-coverage-contract-hotfix.md
	test -f docs/0.6-exact-identity-release-contract-hardening.md
	test -f docs/0.6.1a-sandbox-runtime-probe-hotfix.md
	test -f docs/0.6.1-collector-runtime-sandbox.md
	test -f docs/0.7-rivet-resource-meter-inventory.md
	test -f docs/0.7.3-rivet-stable-accounting-scope-delta-binding.md
	test -f docs/0.7.4a-bounded-negative-claim-envelope-hotfix.md
	test -f docs/0.7.5-effect-obligation-ledger.md
	test -f docs/0.7.7-unexpected-listener-explanation-obligation.md
	test -f docs/0.7.8-unexpected-kernel-module-explanation-obligation.md
	test -f docs/0.7.12-assessment-validity.md
	test -f docs/0.7.13-descriptor-bound-file-fingerprinting.md
	test -f docs/0.7.14-documentation-schema-consistency.md
	test -f docs/0.7.15-descriptor-bound-symlink-inspection.md
	test -f docs/0.7.18-configuration-upgrade-consistency.md
	test -f docs/0.7.17-collector-client-availability.md
	test -f docs/0.7.16-production-binary-hardening.md
	test -f tests/check_config_consistency.py
	test -x tools/embed_default_config.py
	test -f rescue.conf.example
	test -f tests/check_elf_hardening.py
	test -f docs/0.7.15a-baseline-collector-lifecycle-hotfix.md
	test -f docs/current-contract.md
	test -f tests/check_documentation_consistency.py
	test -f docs/0.7.12a-baseline-symmetry-default-workflow.md
	test -f docs/0.7.11-quiet-build-progress-ux.md
	test -f docs/0.7.10-report-priority-ordering.md
	test -f docs/0.7.9-critical-file-integrity-explanation-obligation.md
	test -f tests/integration_build_progress.py
	test -f tests/integration_critical_file_integrity_obligation.py
	test -f include/rescue/operator_defaults.hpp
	test -f src/operator_defaults.cpp
	test -f include/rescue/assessment_validity.hpp
	test -f src/assessment_validity.cpp
	test -f tests/test_assessment_validity.cpp
	test -f include/rescue/baseline_capture.hpp
	test -f src/baseline_capture.cpp
	test -f tests/test_baseline_capture.cpp
	test -f tests/test_file_fingerprint.cpp
	test -f tests/make_baseline_fixture.cpp
	test -f include/rescue/observation_health.hpp
	test -f include/rescue/effect_obligation_ledger.hpp
	test -f src/effect_obligation_ledger.cpp
	test -f src/effect_obligation_ledger_app.cpp
	test -f tests/test_effect_obligation_ledger.cpp
	test -f tests/integration_effect_obligation_ledger.py
	test -f tests/integration_unexpected_listener_obligation.py
	test -f include/rescue/bounded_negative_claim.hpp
	test -f src/bounded_negative_claim.cpp
	test -f src/bounded_negative_claim_app.cpp
	test -f tests/test_bounded_negative_claim.cpp
	test -f tests/integration_bounded_negative_claim.py
	test -f docs/0.7.2-rivet-principal-set-attribution.md
	test -f docs/0.7.1-rivet-meter-delta-watch-uptime.md
	test -f include/rescue/resource_meter_inventory.hpp
	test -f src/resource_meter_inventory.cpp
	test -f tests/test_resource_meter_inventory.cpp
	test -f include/rescue/socket_object_continuity.hpp
	test -f src/socket_object_continuity.cpp
	test -f include/rescue/sensor_principal.hpp
	test -f src/sensor_principal.cpp
	test -f src/pipewire_sensor_observer.cpp
	test -f tests/test_sensor_principal.cpp
	test -f include/rescue/socket_ownership.hpp
	test -f src/socket_ownership.cpp
	test -f tests/test_socket_ownership.cpp
	test -f include/rescue/persistence_surface_coverage.hpp
	test -f src/persistence_surface_coverage.cpp
	test -f tests/test_persistence_surface_coverage.cpp
	test -f include/rescue/persistence_coherence.hpp
	test -f src/persistence_coherence.cpp
	test -f tests/test_persistence_coherence.cpp
	test -f tests/test_persistence_coherence_live.cpp
	test -f tests/test_coverage_challenge.cpp
	test -f src/evidence_index.cpp
	test -f tests/test_evidence_index.cpp
	test -f tests/test_evidence_index_large.cpp
	test -f UPGRADING.md
	test -f include/rescue/observation_archive.hpp
	test -f src/observation_archive.cpp
	test -f include/rescue/archive_commands.hpp
	test -f include/rescue/archive_verify.hpp
	test -f src/archive_commands.cpp
	test -f src/archive_verify.cpp
	test -f tests/test_observation_archive.cpp
	test -f tests/integration_baseline_collector_lease.py
	test -f tests/integration_terminal.py
	test -f tests/integration_doctor.py
	test -f tests/integration_collector_lifecycle.py
	test -f tests/integration_collector_availability.py
	test -f tests/integration_collector_restart.py
	test -f tests/integration_soak.py
	test -f include/rescue/watch_session.hpp
	test -f src/watch_session.cpp
	test -f tests/test_watch_session.cpp
	test -f tests/integration_watch_resume.py
	test -f tests/integration_memory_maps.py
	test -f tests/test_process_reconciliation.cpp
	test -f tests/test_package_integrity.cpp
	test -f .github/workflows/ci.yml
	test ! -e RESTORE.md
	! find . -type d -name '__pycache__' -print -quit | grep -q .
	! find . -type f \( -name '*.pyc' -o -name '*.pyo' \) -print -quit | grep -q .
	! find . -maxdepth 1 -type d -name 'rescue-session-*' -print -quit | grep -q .
	grep -q '^0.7.18$$' VERSION
	grep -q 'Release:.*0.7.18' SAVEPOINT.md
	grep -q 'RESTORE.md.*must not' SAVEPOINT.md
install-check: all
	@stage=$$(mktemp -d); \
	trap 'rm -rf "$$stage"' EXIT; \
	$(MAKE) DESTDIR="$$stage" PREFIX=/usr/local install; \
	for file_mode in \
		"$$stage/usr/local/bin/rescue:755" \
		"$$stage/usr/local/bin/rescue-collector:755" \
		"$$stage/usr/lib/systemd/system/rescue-collector.service:644" \
		"$$stage/usr/lib/systemd/system/rescue-collector.socket:644" \
		"$$stage/usr/lib/tmpfiles.d/rescue.conf:644" \
		"$$stage/etc/rescue/rescue.conf.defaults:644"; do \
		file=$${file_mode%:*}; expected=$${file_mode##*:}; \
		test ! -L "$$file" && test -f "$$file"; \
		test "$$(stat -Lc '%a' "$$file")" = "$$expected"; \
	done; \
	test -f "$$stage/etc/rescue/rescue.conf"; \
	cmp -s rescue.conf.example "$$stage/etc/rescue/rescue.conf.defaults"; \
	cmp -s rescue.conf.example "$$stage/etc/rescue/rescue.conf"; \
	grep -Fqx 'd /run/rescue 0750 root rescue -' "$$stage/usr/lib/tmpfiles.d/rescue.conf"; \
	"$$stage/usr/local/bin/rescue" --help | head -n 1 | grep -F "Rescue $(RELEASE_VERSION)" >/dev/null; \
	"$$stage/usr/local/bin/rescue-collector" --help | head -n 1 | grep -F "Rescue $(RELEASE_VERSION)" >/dev/null; \
	printf '# preserved-upgrade-fixture\n' > "$$stage/etc/rescue/rescue.conf"; \
	upgrade_log="$$stage/upgrade.log"; \
	$(MAKE) DESTDIR="$$stage" PREFIX=/usr/local install >"$$upgrade_log"; \
	grep -q '^# preserved-upgrade-fixture$$' "$$stage/etc/rescue/rescue.conf"; \
	cmp -s rescue.conf.example "$$stage/etc/rescue/rescue.conf.defaults"; \
	grep -F "Preserving existing $$stage/etc/rescue/rescue.conf" "$$upgrade_log" >/dev/null; \
	grep -F "Current package defaults: $$stage/etc/rescue/rescue.conf.defaults" "$$upgrade_log" >/dev/null; \
	"$$stage/usr/local/bin/rescue" doctor --no-config --collector direct >/dev/null; \
	$(MAKE) DESTDIR="$$stage" PREFIX=/usr/local uninstall >/dev/null; \
	test ! -e "$$stage/usr/local/bin/rescue" && test ! -e "$$stage/usr/local/bin/rescue-collector"; \
	test ! -e "$$stage/usr/lib/systemd/system/rescue-collector.service"; \
	test ! -e "$$stage/usr/lib/systemd/system/rescue-collector.socket"; \
	test ! -e "$$stage/usr/lib/tmpfiles.d/rescue.conf"; \
	test ! -e "$$stage/etc/rescue/rescue.conf.defaults"; \
	grep -q '^# preserved-upgrade-fixture$$' "$$stage/etc/rescue/rescue.conf"; \
	echo "Staged install/upgrade/uninstall coherence and config preservation passed."

release-check: package-check audit
	$(MAKE) strict
	$(MAKE) install-check
	$(MAKE) sanitize
	$(MAKE) soak-test
	@echo "Mandatory Rescue $(RELEASE_VERSION) validation passed."

install: all $(SYSTEMD_UPGRADE_TARGET)
	@if [ -z "$(DESTDIR)" ]; then \
		test "$$(id -u)" -eq 0 || { echo "ERROR: system installation requires root (use sudo make install)." >&2; exit 1; }; \
		getent group rescue >/dev/null || { echo "ERROR: required system group rescue does not exist; create it explicitly before installation." >&2; exit 1; }; \
		command -v systemd-tmpfiles >/dev/null || { echo "ERROR: systemd-tmpfiles is required for /run/rescue ownership enforcement." >&2; exit 1; }; \
		$(SYSTEMD_UPGRADE_TARGET) preflight --root / --bindir "$(BINDIR)"; \
	fi
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 $(TARGET) "$(DESTDIR)$(BINDIR)/$(TARGET)"
	install -m 0755 $(COLLECTOR_TARGET) "$(DESTDIR)$(BINDIR)/$(COLLECTOR_TARGET)"
	install -d "$(DESTDIR)$(SYSCONFDIR)"
	install -m 0644 rescue.conf.example "$(DESTDIR)$(SYSCONFDIR)/rescue.conf.defaults"
	@if [ ! -e "$(DESTDIR)$(SYSCONFDIR)/rescue.conf" ]; then \
		install -m 0644 rescue.conf.example "$(DESTDIR)$(SYSCONFDIR)/rescue.conf"; \
	else \
		echo "Preserving existing $(DESTDIR)$(SYSCONFDIR)/rescue.conf"; \
		echo "Current package defaults: $(DESTDIR)$(SYSCONFDIR)/rescue.conf.defaults"; \
		echo "Compare with: diff -u $(DESTDIR)$(SYSCONFDIR)/rescue.conf $(DESTDIR)$(SYSCONFDIR)/rescue.conf.defaults"; \
	fi
	install -d "$(DESTDIR)$(SYSTEMDUNITDIR)"
	@mkdir -p "$(BUILD_DIR)"
	sed 's|@BINDIR@|$(BINDIR)|g' packaging/systemd/rescue-collector.service > "$(BUILD_DIR)/rescue-collector.service"
	install -m 0644 "$(BUILD_DIR)/rescue-collector.service" "$(DESTDIR)$(SYSTEMDUNITDIR)/rescue-collector.service"
	install -m 0644 packaging/systemd/rescue-collector.socket "$(DESTDIR)$(SYSTEMDUNITDIR)/rescue-collector.socket"
	install -d "$(DESTDIR)$(TMPFILESDIR)"
	install -m 0644 packaging/tmpfiles/rescue.conf "$(DESTDIR)$(TMPFILESDIR)/rescue.conf"
	@if [ -z "$(DESTDIR)" ]; then \
		$(SYSTEMD_UPGRADE_TARGET) migrate --root / --bindir "$(BINDIR)"; \
		systemd-tmpfiles --create "$(TMPFILESDIR)/rescue.conf"; \
		rescue_gid="$$(getent group rescue | awk -F: 'NR==1 {print $$3}')"; \
		set -- $$(stat -Lc '%u %g %a' "$(RUNDIR)"); \
		test "$$1" = 0 && test "$$2" = "$$rescue_gid" && test "$$3" = 750 || { echo "ERROR: /run/rescue must be root:rescue 0750 after tmpfiles application." >&2; exit 1; }; \
		systemctl daemon-reload; \
		systemctl disable --now rescue-collector.service >/dev/null 2>&1 || true; \
		systemctl enable --now rescue-collector.socket; \
		$(SYSTEMD_UPGRADE_TARGET) verify --root / --bindir "$(BINDIR)"; \
		effective_exec="$$(systemctl show rescue-collector.service --property=ExecStart --value --no-pager)"; \
		printf '%s\n' "$$effective_exec" | grep -F -- "$(BINDIR)/rescue-collector" >/dev/null || { echo "ERROR: systemd effective ExecStart uses the wrong collector binary." >&2; exit 1; }; \
		printf '%s\n' "$$effective_exec" | grep -F -- "--idle-exit-ms 1000" >/dev/null || { echo "ERROR: systemd effective ExecStart lacks --idle-exit-ms 1000." >&2; exit 1; }; \
		systemctl is-active --quiet rescue-collector.socket || { echo "ERROR: rescue-collector.socket is not active." >&2; exit 1; }; \
		test ! -L "$(RUNDIR)/collector.sock" && test -S "$(RUNDIR)/collector.sock" || { echo "ERROR: collector socket path is not a direct UNIX socket." >&2; exit 1; }; \
		set -- $$(stat -Lc '%u %g %a' "$(RUNDIR)"/collector.sock); \
		test "$$1" = 0 && test "$$2" = "$$rescue_gid" && test "$$3" = 660 || { echo "ERROR: collector socket must be root:rescue 0660." >&2; exit 1; }; \
		sleep 2; \
		if systemctl is-active --quiet rescue-collector.service; then \
			echo "ERROR: rescue-collector.service remained active at rest after installation." >&2; \
			exit 1; \
		fi; \
		echo "Installed and verified socket-activated collector lifecycle."; \
	else \
		echo "Staged installation complete; host systemd state was not modified."; \
	fi

verify-install: $(SYSTEMD_UPGRADE_TARGET)
	@test "$$(id -u)" -eq 0 || { echo "ERROR: verify-install requires root." >&2; exit 1; }
	@getent group rescue >/dev/null || { echo "ERROR: required system group rescue does not exist." >&2; exit 1; }
	@for file_mode in \
		"$(BINDIR)/rescue:755" \
		"$(BINDIR)/rescue-collector:755" \
		"$(SYSTEMDUNITDIR)/rescue-collector.service:644" \
		"$(SYSTEMDUNITDIR)/rescue-collector.socket:644" \
		"$(TMPFILESDIR)/rescue.conf:644" \
		"$(SYSCONFDIR)/rescue.conf.defaults:644"; do \
		file=$${file_mode%:*}; expected=$${file_mode##*:}; \
		test ! -L "$$file" && test -f "$$file" || { echo "ERROR: installed payload path is missing, nonregular, or symlinked: $$file" >&2; exit 1; }; \
		set -- $$(stat -Lc '%u %g %a' "$$file"); \
		test "$$1" = 0 && test "$$2" = 0 && test "$$3" = "$$expected" || { echo "ERROR: installed payload metadata mismatch: $$file" >&2; exit 1; }; \
	done
	@"$(BINDIR)/rescue" --help | head -n 1 | grep -F "Rescue $(RELEASE_VERSION)" >/dev/null || { echo "ERROR: installed rescue binary version does not match $(RELEASE_VERSION)." >&2; exit 1; }
	@"$(BINDIR)/rescue-collector" --help | head -n 1 | grep -F "Rescue $(RELEASE_VERSION)" >/dev/null || { echo "ERROR: installed collector binary version does not match $(RELEASE_VERSION)." >&2; exit 1; }
	@rescue_gid="$$(getent group rescue | awk -F: 'NR==1 {print $$3}')"; \
	set -- $$(stat -Lc '%u %g %a' "$(RUNDIR)"); \
	test "$$1" = 0 && test "$$2" = "$$rescue_gid" && test "$$3" = 750 || { echo "ERROR: /run/rescue is not root:rescue 0750." >&2; exit 1; }
	$(SYSTEMD_UPGRADE_TARGET) verify --root / --bindir "$(BINDIR)"
	@effective_exec="$$(systemctl show rescue-collector.service --property=ExecStart --value --no-pager)"; \
	printf '%s\n' "$$effective_exec" | grep -F -- "$(BINDIR)/rescue-collector" >/dev/null; \
	printf '%s\n' "$$effective_exec" | grep -F -- "--idle-exit-ms 1000" >/dev/null
	systemctl is-active --quiet rescue-collector.socket
	@test ! -L "$(RUNDIR)/collector.sock" && test -S "$(RUNDIR)/collector.sock" || { echo "ERROR: collector socket path is not a direct UNIX socket." >&2; exit 1; }
	@rescue_gid="$$(getent group rescue | awk -F: 'NR==1 {print $$3}')"; \
	set -- $$(stat -Lc '%u %g %a' "$(RUNDIR)"/collector.sock); \
	test "$$1" = 0 && test "$$2" = "$$rescue_gid" && test "$$3" = 660 || { echo "ERROR: collector socket is not root:rescue 0660." >&2; exit 1; }
	@sleep 2; ! systemctl is-active --quiet rescue-collector.service
	@echo "Effective Rescue systemd installation verified."

repair-systemd: $(SYSTEMD_UPGRADE_TARGET)
	@test "$$(id -u)" -eq 0 || { echo "ERROR: repair-systemd requires root." >&2; exit 1; }
	$(SYSTEMD_UPGRADE_TARGET) preflight --root / --bindir "$(BINDIR)"
	$(SYSTEMD_UPGRADE_TARGET) migrate --root / --bindir "$(BINDIR)"
	systemd-tmpfiles --create "$(TMPFILESDIR)/rescue.conf"
	systemctl daemon-reload
	systemctl disable --now rescue-collector.service >/dev/null 2>&1 || true
	systemctl enable --now rescue-collector.socket
	$(MAKE) verify-install

systemd-upgrade-test: $(SYSTEMD_INTEGRITY_TEST) $(SYSTEMD_UPGRADE_TARGET)
	./$(SYSTEMD_INTEGRITY_TEST)

systemd-upgrade-integration-test: $(SYSTEMD_UPGRADE_TARGET)
	python3 tests/integration_systemd_upgrade.py ./$(SYSTEMD_UPGRADE_TARGET)

tmpfiles-runtime-test:
	python3 tests/integration_tmpfiles_runtime.py

check-root: tmpfiles-runtime-test collector-sandbox-runtime-test
	@echo "Root-only validation completed; inspect constituent PASS/SKIP lines above."

pipewire-native-contract:
	@test "$(PIPEWIRE_AVAILABLE)" = "1" || { echo "ERROR: native PipeWire profile was requested but unavailable" >&2; exit 1; }
	@pkg-config --exists libpipewire-0.3
	@echo "Native PipeWire build profile available."

pipewire-fallback-contract:
	@test "$(PIPEWIRE_AVAILABLE)" = "0" || { echo "ERROR: fallback PipeWire profile was not forced" >&2; exit 1; }
	@echo "PipeWire fallback build profile selected."

release-readiness-test: all
	python3 tests/integration_release_readiness.py

uninstall:
	@if [ -z "$(DESTDIR)" ]; then \
		test "$$(id -u)" -eq 0 || { echo "ERROR: system uninstall requires root (use sudo make uninstall)." >&2; exit 1; }; \
		$(SYSTEMCTL) disable --now rescue-collector.socket >/dev/null 2>&1 || true; \
		$(SYSTEMCTL) stop rescue-collector.service >/dev/null 2>&1 || true; \
	fi
	rm -f "$(DESTDIR)$(BINDIR)/$(TARGET)" "$(DESTDIR)$(BINDIR)/$(COLLECTOR_TARGET)"
	rm -f "$(DESTDIR)$(SYSTEMDUNITDIR)/rescue-collector.service" \
	      "$(DESTDIR)$(SYSTEMDUNITDIR)/rescue-collector.socket" \
	      "$(DESTDIR)$(TMPFILESDIR)/rescue.conf" \
	      "$(DESTDIR)$(SYSCONFDIR)/rescue.conf.defaults"
	@if [ -z "$(DESTDIR)" ]; then \
		$(SYSTEMCTL) daemon-reload; \
		$(SYSTEMCTL) reset-failed rescue-collector.service >/dev/null 2>&1 || true; \
		if [ -d "$(RUNDIR)" ] && [ ! -L "$(RUNDIR)" ]; then \
			rmdir "$(RUNDIR)" 2>/dev/null || echo "Runtime directory $(RUNDIR) was preserved because it is not empty."; \
		fi; \
	fi
	@echo "Configuration file $(DESTDIR)$(SYSCONFDIR)/rescue.conf was preserved."

clean:
	rm -rf $(BUILD_DIR) $(TARGET) $(COLLECTOR_TARGET)

tree:
	@find . -path './build' -prune -o -type f -print | sort

-include $(DEPENDENCIES)
-include $(BUILD_DIR)/tests/*.d
