PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK is undefined. Set it to the installed PS5 Payload SDK.)
endif

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := DDD_Offline_Readiness_v0.4.0.elf
ONLINE_ELF := DDD_Sony_Online_Pairing_v0.1.0.elf
ONLINE_V020_ELF := DDD_Sony_Online_Pairing_v0.2.0.elf
DDD_V109_ELF := DDD_Reader_v1.0.9.elf
DDD_V110_ELF := DDD_Reader_v1.1.0.elf
DDD_V111_ELF := DDD_Reader_v1.1.1.elf
DDD_V112_ELF := DDD_Reader_v1.1.2.elf
DDD_V113_ELF := DDD_Reader_v1.1.3.elf
DDD_V114_ELF := DDD_Reader_v1.1.4.elf
DDD_V115_ELF := DDD_Reader_v1.1.5.elf
DDD_V116_ELF := DDD_Reader_v1.1.6.elf
DDD_V117_ELF := DDD_Reader_v1.1.7.elf
DDD_V118_ELF := DDD_Reader_v1.1.8.elf
DDD_V119_ELF := DDD_Reader_v1.1.9.elf
DDD_V120_RC1_ELF := DDD_Reader_v1.2.0-rc.1.elf
DDD_V121_RC1_ELF := DDD_Reader_v1.2.1-rc.1.elf
DDD_V122_RC1_ELF := DDD_Reader_v1.2.2-rc.1.elf
DDD_V123_RC1_ELF := DDD_Reader_v1.2.3-rc.1.elf
DDD_V124_RC1_ELF := DDD_Reader_v1.2.4-rc.1.elf
DDD_V112R_ELF := DDD_Reader_v1.1.2-R.elf
CFLAGS := -std=c11 -Wall -Wextra -Werror -O2

.PHONY: all clean test
all: $(ELF) $(ONLINE_ELF) $(ONLINE_V020_ELF) $(DDD_V109_ELF) $(DDD_V110_ELF) $(DDD_V111_ELF) $(DDD_V112_ELF) $(DDD_V113_ELF) $(DDD_V114_ELF) $(DDD_V115_ELF) $(DDD_V116_ELF) $(DDD_V117_ELF) $(DDD_V118_ELF) $(DDD_V119_ELF) $(DDD_V120_RC1_ELF) $(DDD_V121_RC1_ELF) $(DDD_V122_RC1_ELF) $(DDD_V123_RC1_ELF) $(DDD_V124_RC1_ELF) $(DDD_V112R_ELF)

$(ELF): src/main.c
	$(CC) $(CFLAGS) -o $@ $<

$(ONLINE_ELF): src/online_preflight.c
	$(CC) $(CFLAGS) -o $@ $<

$(ONLINE_V020_ELF): src/online_preflight_v020.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V109_ELF): src/ddd_reader_v100.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V110_ELF): src/ddd_reader_v110.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V111_ELF): src/ddd_reader_v111.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V112_ELF): src/ddd_reader_v112.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V113_ELF): src/ddd_reader_v113.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V114_ELF): src/ddd_reader_v114.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V115_ELF): src/ddd_reader_v115.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V116_ELF): src/ddd_reader_v116.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V117_ELF): src/ddd_reader_v117.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V118_ELF): src/ddd_reader_v118.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V119_ELF): src/ddd_reader_v119.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V120_RC1_ELF): src/ddd_reader_v120.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V121_RC1_ELF): src/ddd_reader_v121.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V122_RC1_ELF): src/ddd_reader_v122.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V123_RC1_ELF): src/ddd_reader_v123.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V124_RC1_ELF): src/ddd_reader_v124.c
	$(CC) $(CFLAGS) -o $@ $<

$(DDD_V112R_ELF): src/ddd_reader_v112r.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f DDD_Probe_v0.1.0.elf DDD_Status_v0.3.0.elf $(ELF) $(ONLINE_ELF) $(ONLINE_V020_ELF) $(DDD_V109_ELF) $(DDD_V110_ELF) $(DDD_V111_ELF) $(DDD_V112_ELF) $(DDD_V113_ELF) $(DDD_V114_ELF) $(DDD_V115_ELF) $(DDD_V116_ELF) $(DDD_V117_ELF) $(DDD_V118_ELF) $(DDD_V119_ELF) $(DDD_V120_RC1_ELF) $(DDD_V121_RC1_ELF) $(DDD_V122_RC1_ELF) $(DDD_V112R_ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^
