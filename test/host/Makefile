# Host-side tests for Moonstone's pure-C modules (no board, no ESP-IDF).
#
#   make              unit tests (gcc, ASan + UBSan)
#   make fuzz-smoke   fuzz target with a gcc random driver (no clang needed)
#   make fuzz         libFuzzer, coverage-guided (needs clang: apt install clang)
#   make all-tests    test + fuzz-smoke
#   make clean

ROOT      := ../..
B         := build
INC       := -I$(ROOT)/components/decoys/decoy_core/include -I$(ROOT)/components/detect/include -I$(ROOT)/components/event/include -I$(ROOT)/components/packs/include -I$(ROOT)/components/decoys/engine_line_login/include -I$(ROOT)/components/decoys/engine_banner/include -I$(ROOT)/components/decoys/engine_http/include -I$(ROOT)/components/decoys/req_parse/include -I$(ROOT)/components/decoys/engine_rtsp/include -I$(ROOT)/components/decoys/engine_adb/include -I$(ROOT)/components/hostid/include
SRC_TEL   := $(ROOT)/components/decoys/engine_line_login/telnet_proto.c
SRC_LL    := $(ROOT)/components/decoys/engine_line_login/line_login.c
SRC_BN    := $(ROOT)/components/decoys/engine_banner/banner.c
SRC_RP    := $(ROOT)/components/decoys/req_parse/http_req.c $(ROOT)/components/decoys/req_parse/digest.c
SRC_HT    := $(SRC_RP) $(ROOT)/components/decoys/engine_http/http_login.c
SRC_RT    := $(ROOT)/components/decoys/engine_rtsp/rtsp.c
SRC_AD    := $(ROOT)/components/decoys/engine_adb/adb.c
SRC_DET   := $(ROOT)/components/detect/detect_core.c $(ROOT)/components/detect/ident.c
SRC_PACK  := $(ROOT)/components/packs/pack.c
SRC_INTEL := $(ROOT)/components/packs/intel.c
SRC_HID   := $(ROOT)/components/hostid/lanparse.c $(ROOT)/components/hostid/webparse.c $(ROOT)/components/hostid/tcpfp.c $(ROOT)/components/hostid/ident_core.c $(ROOT)/components/hostid/hostid_core.c $(ROOT)/components/hostid/gateway_core.c $(SRC_INTEL) $(ROOT)/components/detect/ident.c $(ROOT)/components/event/json_writer.c
IDF_PY    ?= $(HOME)/.espressif/python_env/idf6.1_py3.13_env/bin/python
PACKC     := $(IDF_PY) $(ROOT)/tools/packc.py --packs $(ROOT)/packs
SRC_EVT   := $(ROOT)/components/event/json_writer.c $(ROOT)/components/event/event_schema.c
WARN      := -std=c11 -Wall -Wextra -Werror -Wshadow -Wconversion -Wno-sign-conversion
SAN       := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
CC        ?= gcc
CLANG     ?= clang
FUZZ_SECS ?= 60

# Every host binary depends on every project header: a changed limit (e.g.
# DETECT_CLIENT_MAX) must rebuild the tests, not leave stale binaries behind.
HDRS      := $(shell find $(ROOT)/components -path '*/include/*.h' -not -path '*managed_components*')

.PHONY: test packs fuzz fuzz-smoke all-tests check-no-capture clean
test: $(B)/test_telnet $(B)/test_detect $(B)/test_event $(B)/test_http $(B)/test_adb $(B)/test_pack $(B)/test_hostid $(B)/test_voice_level $(B)/test_announce $(B)/test_idle $(B)/test_auth $(B)/test_owner $(B)/test_settings $(B)/packs.bin $(B)/intel.bin packs
	./$(B)/test_telnet
	./$(B)/test_detect
	./$(B)/test_event
	./$(B)/test_http
	./$(B)/test_adb $(B)/packs.bin
	./$(B)/test_pack $(B)/packs.bin
	./$(B)/test_hostid $(B)/intel.bin
	./$(B)/test_voice_level
	./$(B)/test_announce
	./$(B)/test_idle
	./$(B)/test_auth
	./$(B)/test_owner
	./$(B)/test_settings

all-tests: check-no-capture test fuzz-smoke

# Microphone policy guard: the audio rail may be powered for alarm beeps, but
# no firmware source may ever create an I2S RX channel, read I2S, or touch the
# codec->ESP data pin (GPIO16 / I2S DIN). Fails the run if any of that appears.
CAPTURE_PATTERNS := i2s_channel_read|I2S_DIR_RX|i2s_new_channel\([^)]*,[^)]*,[[:space:]]*&|GPIO_NUM_16|esp_codec_dev_read|PDM_RX|i2s_pdm_rx
check-no-capture:
	@if grep -rnE '$(CAPTURE_PATTERNS)' $(ROOT)/components $(ROOT)/main --include='*.c' --include='*.h'; then \
		echo "FAIL: audio-capture code found (microphone must never be recorded)"; exit 1; \
	else echo "check-no-capture: OK (no I2S RX / mic capture code in firmware sources)"; fi

$(B):
	mkdir -p $(B)

$(B)/test_telnet: test_telnet.c $(SRC_TEL) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) $(INC) $(filter %.c,$^) -o $@

$(B)/test_detect: test_detect.c $(SRC_DET) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) $(INC) $(filter %.c,$^) -o $@

$(B)/test_idle: test_idle.c $(ROOT)/components/display/idle_screen.c $(ROOT)/components/display/include/idle_screen.h | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -I$(ROOT)/components/display/include $(filter %.c,$^) -o $@

$(B)/test_auth: test_auth.c $(ROOT)/components/auth/auth_core.c $(ROOT)/components/auth/include/auth_core.h | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -I$(ROOT)/components/auth/include $(filter %.c,$^) -o $@

$(B)/test_owner: test_owner.c $(ROOT)/components/decoys/engine_http/http_login.c $(SRC_RP) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -Istubs $(INC) $(filter %.c,$^) -o $@

$(B)/test_settings: test_settings.c $(ROOT)/components/settings/settings_core.c $(ROOT)/components/event/json_writer.c $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -I$(ROOT)/components/settings/include -I$(ROOT)/components/event/include $(filter %.c,$^) -o $@

$(B)/test_event: test_event.c $(SRC_EVT) $(SRC_DET) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) $(INC) $(filter %.c,$^) -o $@

$(B)/test_http: test_http.c $(SRC_RP) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) $(INC) $(filter %.c,$^) -o $@

$(B)/test_adb: test_adb.c $(SRC_AD) $(SRC_PACK) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -Istubs $(INC) $(filter %.c,$^) -o $@

$(B)/test_pack: test_pack.c $(SRC_PACK) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) $(INC) $(filter %.c,$^) -o $@

$(B)/test_hostid: test_hostid.c $(SRC_HID) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) $(INC) $(filter %.c,$^) -o $@

# Speech level (voice): normalise + soft limiter.
$(B)/test_voice_level: test_voice_level.c $(ROOT)/components/voice/voice_level.c $(ROOT)/components/voice/voice_level.h | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -I$(ROOT)/components/voice $(filter %.c,$^) -lm -o $@

# Alarm sentences: packs/voice/announcements.yaml -> table -> announce.c. When the
# voice parts are fetched (tools/fetch_voice.sh), also checks every sentence
# against the voice's dictionary.
VOICE_TP  := $(ROOT)/components/voice/third_party
$(B)/announce_table.h: $(ROOT)/tools/voicegen.py $(ROOT)/packs/voice/announcements.yaml $(ROOT)/components/detect/ident.c $(wildcard $(ROOT)/packs/traps/*/trap.yaml) | $(B)
	$(IDF_PY) $(ROOT)/tools/voicegen.py --packs $(ROOT)/packs --ident $(ROOT)/components/detect/ident.c --out $@

ifneq ($(wildcard $(VOICE_TP)/nano_lex_g2p.c),)
ANN_LEX := -DWITH_LEX -DNANO_LEX_WITH_SILVER=0 -I$(VOICE_TP) $(VOICE_TP)/nano_lex_g2p.c $(VOICE_TP)/nano_lex_tables.c
endif
$(B)/test_announce: test_announce.c $(ROOT)/components/voice/announce.c $(ROOT)/components/voice/include/announce.h $(B)/announce_table.h | $(B)
	$(CC) $(WARN) -I$(ROOT)/components/voice/include -I$(B) -c $(ROOT)/components/voice/announce.c -o $(B)/announce.strict.o
	$(CC) $(WARN) -I$(ROOT)/components/voice/include -I$(B) -c test_announce.c -o $(B)/test_announce.strict.o
	$(CC) -std=gnu11 -O1 -g $(SAN) -I$(ROOT)/components/voice/include -I$(B) test_announce.c $(ROOT)/components/voice/announce.c $(ANN_LEX) -o $@

# LAN intel (vendors by MAC prefix, scan-back ports).
$(B)/intel.bin: $(ROOT)/tools/packc.py $(shell find $(ROOT)/packs/intel -type f) | $(B)
	$(PACKC) --intel-out $@

# Pack replay: every packs/traps/<id>/tests/<name>.transcript runs through the
# real engine code; the event must match <name>.expect.yaml (replay_check.py).
$(B)/replay: replay.c $(SRC_LL) $(SRC_BN) $(SRC_HT) $(SRC_RT) $(SRC_AD) $(SRC_TEL) $(SRC_PACK) $(SRC_DET) $(SRC_EVT) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -Istubs $(INC) $(filter %.c,$^) -o $@

packs: $(B)/replay $(B)/packs.bin
	@n=0; for t in $(ROOT)/packs/traps/*/tests/*.transcript; do \
		trap=$$(basename $$(dirname $$(dirname $$t))); exp=$${t%.transcript}.expect.yaml; \
		./$(B)/replay $(B)/packs.bin $$trap $$t android-b074 > $(B)/replay.json || exit 1; \
		$(IDF_PY) replay_check.py $$exp $$t < $(B)/replay.json || exit 1; \
		n=$$((n+1)); echo "replay: $$trap/$$(basename $$t) OK"; \
	done; echo "packs: $$n transcript(s) replayed OK"

# Compiled pack for the development persona; rebuilt when any pack file changes.
$(B)/packs.bin: $(ROOT)/tools/packc.py $(shell find $(ROOT)/packs -type f) | $(B)
	$(PACKC) --check
	$(PACKC) --persona android-tvbox --out $@

$(B)/fuzz_telnet_smoke: fuzz_telnet.c $(SRC_TEL) $(SRC_DET) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -DFUZZ_STANDALONE $(INC) $(filter %.c,$^) -o $@

fuzz-smoke: $(B)/fuzz_telnet_smoke $(B)/fuzz_engines $(B)/fuzz_lan_smoke $(B)/packs.bin
	./$(B)/fuzz_telnet_smoke 2000000
	./$(B)/fuzz_engines $(B)/packs.bin 300000
	./$(B)/fuzz_lan_smoke 1000000

$(B)/fuzz_lan_smoke: fuzz_lan.c $(SRC_HID) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -DFUZZ_STANDALONE $(INC) $(filter %.c,$^) -o $@

$(B)/fuzz_engines: fuzz_engines.c $(SRC_LL) $(SRC_BN) $(SRC_HT) $(SRC_RT) $(SRC_AD) $(SRC_TEL) $(SRC_PACK) $(SRC_DET) $(HDRS) | $(B)
	$(CC) $(WARN) -O1 -g $(SAN) -Istubs $(INC) $(filter %.c,$^) -o $@

$(B)/fuzz_telnet: fuzz_telnet.c $(SRC_TEL) $(SRC_DET) $(HDRS) | $(B)
	@command -v $(CLANG) >/dev/null || { echo "clang not found: sudo apt install clang  (or use: make fuzz-smoke)"; exit 1; }
	$(CLANG) $(WARN) -O1 -g -fsanitize=fuzzer,address,undefined $(INC) $(filter %.c,$^) -o $@

fuzz: $(B)/fuzz_telnet
	mkdir -p $(B)/corpus
	./$(B)/fuzz_telnet -max_total_time=$(FUZZ_SECS) -max_len=4097 $(B)/corpus

clean:
	rm -rf $(B)
