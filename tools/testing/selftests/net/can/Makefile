# SPDX-License-Identifier: GPL-2.0

top_srcdir = ../../../../..

CFLAGS += -Wall -Wl,--no-as-needed -O2 -g -I$(top_srcdir)/tools/include $(KHDR_INCLUDES)

TEST_PROGS := test_raw_filter.sh

TEST_FILES := j1939_lib.sh

TEST_INCLUDES := ../lib.sh $(wildcard ../lib/sh/*.sh)

TEST_GEN_FILES := test_raw_filter
# sets up the CAN gateway for j1939_lib.sh
TEST_GEN_FILES += j1939_gw

include ../../lib.mk
