# slc-porttest: the SLC16's serial port test. Built by Buildroot (../con-ng-porttest.mk)
# for the unit and by tests/test_porttest.sh for the host. O is where the output goes.
O ?= .
CC ?= cc
WARN = -std=gnu11 -Wall -Wextra -Werror

$(O)/slc-porttest: porttest.c
	$(CC) $(WARN) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f $(O)/slc-porttest

.PHONY: clean
