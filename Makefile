PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK is undefined. Set it to the installed PS5 Payload SDK.)
endif

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := DDD_Offline_Readiness_v0.4.0.elf DDD_Sony_Online_Pairing_v0.1.0.elf
ONLINE_ELF := DDD_Sony_Online_Pairing_v0.1.0.elf
CFLAGS := -std=c11 -Wall -Wextra -Werror -O2

.PHONY: all clean test
all: $(ELF) $(ONLINE_ELF)

$(ELF): src/main.c
	$(CC) $(CFLAGS) -o $@ $<

$(ONLINE_ELF): src/online_preflight.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f DDD_Probe_v0.1.0.elf DDD_Status_v0.3.0.elf DDD_Offline_Readiness_v0.4.0.elf

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^
