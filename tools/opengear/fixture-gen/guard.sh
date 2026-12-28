#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The fixtures of console-c/tests/test_guard.c: what the Go service's guard makes. From anywhere.
cd "$(dirname "$0")/../../../console" && go test ./internal/guard -run TestPagesForC -update
