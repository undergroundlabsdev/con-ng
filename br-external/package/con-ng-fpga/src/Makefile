# slc-fpga: the SLC16's FPGA loader. Built by Buildroot (../con-ng-fpga.mk) for the unit
# and by tests/test_fpga_cli.sh for the host. O is where the objects and the program go.
O ?= .
CC ?= cc
WARN = -std=gnu11 -Wall -Wextra -Werror
OBJS = main.o jam.o sha256.o jtag.o pins_x15jtag.o boardid.o

$(O)/slc-fpga: $(addprefix $(O)/,$(OBJS))
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

$(O)/%.o: %.c $(wildcard *.h)
	$(CC) $(WARN) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(addprefix $(O)/,$(OBJS)) $(O)/slc-fpga

.PHONY: clean
