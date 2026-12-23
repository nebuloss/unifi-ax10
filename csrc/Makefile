# Cross-build the native AX10 agent for the device (armel, glibc 2.26).
# Links the device's own libcrypto 1.0.2 + libz 1.2.7 dynamically, so the
# binary is tiny enough for the 128 KB icons partition.
#
# Toolchain + device link-libs live on the build host (dev-build):
#   CC      = ~/x-tools/ax10-cc  (Bootlin armv5-eabi glibc 2.26, LD_LIBRARY_PATH wrapper)
#   LIBDIR  = ~/x-tools/ax10-libs (device libcrypto/libz/libc .so + .so symlinks)

# plain '=' (not '?='): '?=' will not override make's built-in CC=cc default,
# which silently built a host x86-64 binary. Command-line 'make CC=...' still wins.
CC      = $(HOME)/x-tools/ax10-cc
LIBDIR  ?= $(HOME)/x-tools/ax10-libs
CFLAGS  ?= -O2 -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?= -L$(LIBDIR) -Wl,-rpath-link,$(LIBDIR) -lcrypto -lz

ax10: ax10.c
	$(CC) $(CFLAGS) -o $@ ax10.c $(LDFLAGS)
	$(CC) $(CFLAGS) -s -o $@.stripped ax10.c $(LDFLAGS)
	@echo "size: $$(wc -c < $@.stripped) bytes (stripped)"

clean:
	rm -f ax10 ax10.stripped

.PHONY: clean
