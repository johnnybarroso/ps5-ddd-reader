PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK is undefined. Set it to the installed PS5 Payload SDK.)
endif

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

ELF := DDD_Probe_v0.1.0.elf
CFLAGS := -Wall -Wextra -Werror -O2

.PHONY: all clean test
all: $(ELF)

$(ELF): src/main.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^
