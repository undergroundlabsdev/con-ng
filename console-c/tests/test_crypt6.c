/* SPDX-License-Identifier: GPL-2.0-only */
/* crypt6: the cases of console/internal/auth/crypt_test.go and store_unit_test.go, and hashes
 * the Go code made. */
#include "t.h"

#include <crypt.h>
#include <time.h>

#include "crypt6.h"

/* The SHA-crypt specification's SHA-512 vectors (Drepper), as crypt_test.go has them: the
 * setting, the password, the hash. */
static const struct {
	const char *setting, *password, *want;
} vectors[] = {
	{"$6$saltstring", "Hello world!",
	 "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
	{"$6$rounds=10000$saltstringsaltstring", "Hello world!",
	 "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
	{"$6$rounds=5000$toolongsaltstring", "This is just a test",
	 "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
	{"$6$rounds=1400$anotherlongsaltstring",
	 "a very much longer text to encrypt.  This one even stretches over morethan one line.",
	 "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"},
	{"$6$rounds=77777$short", "we have a short salt string but not a short password",
	 "$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"},
	{"$6$rounds=123456$asaltof16chars..", "a short string",
	 "$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1"},
	{"$6$rounds=10$roundstoolow", "the minimum number is still observed",
	 "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."},
};

/* Made by the Go code (auth.HashPassword) when these tests were written. */
#define GO_HASH_DECOY \
	"$6$rounds=2500$kgyrf.PGD/ksstHY$2njhokXDgSC//qrAMUynxaZS6Xh74WW.3EicvMzCa750SpbyZCFt3lNLsvo1GRV.KQFlAYrFzquxdgEWk00Wy0"
/* The password: 'a' + i%26 for i in 0..127, 128 bytes. */
#define GO_HASH_128 \
	"$6$rounds=2500$MPexmQh/tWBXoFsU$4lYmYP.ghDi3h59tMUgAb1b5/Zapgma0XXF5MCGyGoaTf06DWj2TtA.74lI7twMdDDShiX6a9hfFO4o5HfcVO0"

static void pw128(char out[129])
{
	for (int i = 0; i < 128; i++)
		out[i] = (char)('a' + i % 26);
	out[128] = '\0';
}

/* The vector's rounds, if it gives them (5000, the default, if not). */
static long rounds_of(const char *setting)
{
	const char *r = strstr(setting, "rounds=");
	return r != NULL ? strtol(r + 7, NULL, 10) : 5000;
}

TEST(drepper_vectors)
{
	for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
		if (rounds_of(vectors[i].want) > CRYPT6_MAX_ROUNDS) {
			/* Over the cap (R12): refused, though the C library makes the vector. */
			CHECK_INT(crypt6_check(vectors[i].password, vectors[i].want), 0);
			struct crypt_data *cd = calloc(1, sizeof *cd);
			REQUIRE(cd != NULL);
			const char *h = crypt_r(vectors[i].password, vectors[i].setting, cd);
			CHECK_STR(h, vectors[i].want);
			free(cd);
			continue;
		}
		if (!CHECK_INT(crypt6_check(vectors[i].password, vectors[i].want), 1))
			fprintf(stderr, "  vector %zu: %s\n", i, vectors[i].want);
		/* One byte off in the password, and in the digest. */
		char pw[128];
		snprintf(pw, sizeof pw, "%s", vectors[i].password);
		pw[0] ^= 1;
		CHECK_INT(crypt6_check(pw, vectors[i].want), 0);
		char h[160];
		snprintf(h, sizeof h, "%s", vectors[i].want);
		h[strlen(h) - 1] = h[strlen(h) - 1] == 'a' ? 'b' : 'a';
		CHECK_INT(crypt6_check(vectors[i].password, h), 0);
	}
}

TEST(go_made_hashes)
{
	CHECK_INT(crypt6_check("decoy", GO_HASH_DECOY), 1);
	CHECK_INT(crypt6_check("decoz", GO_HASH_DECOY), 0);
	char pw[129];
	pw128(pw);
	CHECK_INT(crypt6_check(pw, GO_HASH_128), 1);
	pw[127] = 'z';
	CHECK_INT(crypt6_check(pw, GO_HASH_128), 0);
}

TEST(hash_and_check)
{
	char h[128], h2[128];
	REQUIRE(crypt6_hash("correct horse", h) == 0);
	CHECK(strncmp(h, "$6$rounds=2500$", 15) == 0);
	CHECK_INT(strlen(h), 15 + 16 + 1 + 86);
	for (int i = 15; i < 31; i++)
		CHECK(strchr("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", h[i]) != NULL);
	CHECK_INT(h[31], '$');
	CHECK_INT(crypt6_check("correct horse", h), 1);
	CHECK_INT(crypt6_check("correct horsf", h), 0);
	CHECK_INT(crypt6_check("", h), 0);
	REQUIRE(crypt6_hash("correct horse", h2) == 0);
	CHECK(strcmp(h, h2) != 0); /* a fresh salt */
	char pw[129];
	pw128(pw);
	REQUIRE(crypt6_hash(pw, h) == 0); /* 128 bytes: the most there may be */
	CHECK_INT(crypt6_check(pw, h), 1);
}

TEST(refused_passwords)
{
	char h[128], pw[1026];
	errno = 0;
	CHECK_INT(crypt6_hash("", h), -1);
	CHECK_INT(errno, EINVAL);
	memset(pw, 'x', 129);
	pw[129] = '\0';
	errno = 0;
	CHECK_INT(crypt6_hash(pw, h), -1);
	CHECK_INT(errno, EINVAL);
	memset(pw, 'a', 1025);
	pw[1025] = '\0';
	CHECK_INT(crypt6_hash(pw, h), -1);
	/* An over-long password is refused outright, not hashed. */
	REQUIRE(crypt6_hash("short one", h) == 0);
	memset(pw, 'x', 1000);
	pw[1000] = '\0';
	CHECK_INT(crypt6_check(pw, h), 0);
	char p129[130];
	memset(p129, 'a', 129);
	p129[129] = '\0';
	CHECK_INT(crypt6_check(p129, GO_HASH_128), 0);
	CHECK_INT(crypt6_check(NULL, h), 0);
	CHECK_INT(crypt6_check("x", NULL), 0);
}

TEST(malformed_hashes)
{
	static const char *const bad[] = {
		"", "x", "$6$", "$6$salt", "$1$salt$abc", "$5$salt$abc", "$6$rounds=abc$salt$x",
		"$6$sa lt$x", "!", "*", "$6$salt$tooshort",
		/* An 85-character digest, and an 87-character one. */
		"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz",
		"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1x",
		/* Too many parts, a salt outside the alphabet, rounds without a salt, no salt. */
		"$6$rounds=5000$a$b$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		"$6$salt:ring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		"$6$rounds=5000$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		"$6$$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		"$6$rounds=-5$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		"x$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		"$7$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		if (!CHECK_INT(crypt6_check("x", bad[i]), 0) || !CHECK_INT(crypt6_check("", bad[i]), 0))
			fprintf(stderr, "  hash %s\n", bad[i]);
	}
	/* A salt the C library may take but Go refuses: refused, whatever the digest. */
	struct crypt_data *cd = calloc(1, sizeof *cd);
	REQUIRE(cd != NULL);
	const char *h = crypt_r("Hello world!", "$6$salt!ring", cd);
	if (h != NULL && strncmp(h, "$6$salt!ring$", 13) == 0)
		CHECK_INT(crypt6_check("Hello world!", h), 0);
	else
		fprintf(stderr, "  (this C library refuses the salt itself)\n");
	free(cd);
}

/* A hash made with rounds: crypt_r of pw under "$6$rounds=N$" and a fixed salt. */
static void hash_with_rounds(const char *pw, const char *rounds, char out[160])
{
	char setting[64];
	snprintf(setting, sizeof setting, "$6$rounds=%s$abcdefghijklmnop", rounds);
	struct crypt_data *cd = calloc(1, sizeof *cd);
	const char *h = cd != NULL ? crypt_r(pw, setting, cd) : NULL;
	snprintf(out, 160, "%s", h != NULL ? h : "");
	free(cd);
}

static double mono_s(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* R12: rounds above CRYPT6_MAX_ROUNDS are refused at once, before any hashing; the cap
 * itself is checked. */
TEST(rounds_cap)
{
	char h[160];
	hash_with_rounds("pw", "100000", h);
	REQUIRE(strncmp(h, "$6$rounds=100000$", 17) == 0);
	CHECK_INT(crypt6_check("pw", h), 1);
	CHECK_INT(crypt6_check("pX", h), 0);
	hash_with_rounds("pw", "100001", h);
	REQUIRE(strncmp(h, "$6$rounds=100001$", 17) == 0);
	CHECK_INT(crypt6_check("pw", h), 0);
	/* A hand-edited hash with a huge count: refused without computing (a billion rounds
	 * would take minutes even here). Its digest is anything well formed. */
	static const char *const huge[] = {
		"$6$rounds=999999999$abcdefghijklmnop$",
		"$6$rounds=99999999999999999999999$abcdefghijklmnop$",
		"$6$rounds=+100001$abcdefghijklmnop$",
		"$6$rounds=0000000100001$abcdefghijklmnop$",
	};
	for (size_t i = 0; i < sizeof huge / sizeof huge[0]; i++) {
		char bad[256];
		snprintf(bad, sizeof bad, "%s%s", huge[i],
			 "eNQ9ECs85axzF.N/MA4K9cu6hirwXUeK7F25X9usOJlHh/.5AwBG6aUL2kSiZ3ObzethkMqgZPf/4J.R.3BPO0");
		double t0 = mono_s();
		if (!CHECK_INT(crypt6_check("pw", bad), 0))
			fprintf(stderr, "  hash %s\n", bad);
		CHECK(mono_s() - t0 < 0.5);
	}
}
