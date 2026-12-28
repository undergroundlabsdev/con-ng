/* SPDX-License-Identifier: GPL-2.0-only */
/* SHA-384 (sha384.h). Its HMAC is checked against the Go service's keys in test_guard.c. */
#include <string.h>

#include "sha384.h"
#include "t.h"

/* FIPS 180-4's examples and its longest padding, in pieces. */
TEST(sha384)
{
	static const struct {
		const char *in, *out;
	} t[] = {{"", "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"},
		 {"abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"},
		 {"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
		  "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
		for (size_t cut = 0; cut <= strlen(t[i].in); cut += 13) {
			struct sha384 h;
			unsigned char d[SHA384_LEN];
			char x[2 * SHA384_LEN + 1];
			sha384_start(&h);
			sha384_add(&h, t[i].in, cut);
			sha384_add(&h, t[i].in + cut, strlen(t[i].in) - cut);
			sha384_end(&h, d);
			for (int k = 0; k < SHA384_LEN; k++)
				snprintf(x + 2 * k, 3, "%02x", d[k]);
			CHECK_STR(x, t[i].out);
		}
}

/* Every length around one and two blocks: the hash of their hashes, as Python's hashlib has it. */
TEST(every_length)
{
	unsigned char in[260], d[SHA384_LEN];
	char x[2 * SHA384_LEN + 1];
	struct sha384 all, h;
	for (size_t i = 0; i < sizeof in; i++)
		in[i] = (unsigned char)i;
	sha384_start(&all);
	for (size_t n = 0; n <= sizeof in; n++) {
		sha384_start(&h);
		sha384_add(&h, in, n);
		sha384_end(&h, d);
		sha384_add(&all, d, sizeof d);
	}
	sha384_end(&all, d);
	for (int k = 0; k < SHA384_LEN; k++)
		snprintf(x + 2 * k, 3, "%02x", d[k]);
	CHECK_STR(x, "f9d6df1d872ef4e7e2d16e0757021afcd81361d3cacf074f9e07527e6e6e12b3917babb6ab7bd3e942bbcc97295a47f0");
}
