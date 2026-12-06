#!/usr/bin/env bash
# Spoken alarm (CONFIG_MOONSTONE_VOICE): fetch the third-party parts at a pinned
# sanoTTS revision. Nothing fetched here is committed (see .gitignore):
#   components/voice/third_party/   e12nano runtime (MIT), S3 SIMD kernels and
#                                   port (sanoTTS ESPHome component, GPL-3.0+),
#                                   dictionary text-to-phoneme (misaki data,
#                                   Apache-2.0), licence files
#   components/voice/data/          e12nano int8 weights + the short golden row
# Voice: en_us_e12nano (294,642 params, 24 kHz, Kokoro af_heart lineage),
# picked by ear and for its fit to the chip.
# Usage: tools/fetch_voice.sh   (needs git and network; idempotent)
set -euo pipefail

SANO_URL=https://github.com/Ampixa/sanoTTS.git
SANO_REV=aa1deb1e3914cf53e64cd4958d7acc9a4b31ce5a

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "fetching sanoTTS $SANO_REV"
git -c advice.detachedHead=false clone -q --filter=blob:none --no-checkout "$SANO_URL" "$tmp/sano"
git -C "$tmp/sano" checkout -q "$SANO_REV"
s="$tmp/sano"
c="$s/esphome/components/sanotts"
fx="$s/mcu/test/fixtures/en_us_e12nano_short"
(cd "$fx" && sha256sum -c --quiet SHA256SUMS)

tp="$root/components/voice/third_party"
rm -rf "$tp" && mkdir -p "$tp/licenses"
cp "$c"/snt_nano.c "$c"/snt_nano.h "$c"/snt_port.h "$c"/snt_arch.h "$c"/nano_q8_meta.h \
   "$c"/snt_kernels_ref.c "$c"/snt_kernels_esp32s3.c "$c"/snt_matvec_esp32s3_asm.c \
   "$c"/snt_port_esphome.c \
   "$c"/nano_lex_g2p.c "$c"/nano_lex_g2p.h "$c"/nano_lex_tables.c "$c"/nano_lex_tables.h "$tp/"
cp "$s/LICENSE" "$s/LICENSE.MIT" "$tp/licenses/"
cp "$s/pypkg/sanotts/g2p_data/LICENSE.misaki.txt" "$s/pypkg/sanotts/g2p_data/NOTICE.md" "$tp/licenses/"
# Moonstone's fix: an out-of-bounds read in the sine table (found by UBSan).
patch -s -d "$tp" -p1 < "$root/components/voice/sanotts_nano.patch"

d="$root/components/voice/data"
rm -rf "$d" && mkdir -p "$d"
cp "$fx"/front_q8.bin "$fx"/model_q8.bin "$fx"/r00_ids.bin "$fx"/r00_durs.bin "$fx"/r00_audio.bin \
   "$fx"/rows.txt "$fx"/SHA256SUMS "$d/"

echo "voice parts fetched (sanoTTS ${SANO_REV:0:7}, e12nano)"
