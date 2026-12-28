/* SPDX-License-Identifier: GPL-2.0-only */
/* panelcfg: front-panel.json as the Go code reads and writes it (panelcfg_test.go's cases). */
#include "panelcfg.h"

#include <fcntl.h>

#include "t.h"

static const char *at(const char *name)
{
	static char p[4400];
	snprintf(p, sizeof p, "%s/%s", t_tmpdir(), name);
	return p;
}

static void write_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	if (!CHECK(f != NULL))
		return;
	fputs(text, f);
	fclose(f);
}

TEST(none_is_both_allowed)
{
	struct panelcfg c = {false, false};
	char err[512] = "";
	CHECK_INT(panelcfg_load(at("front-panel.json"), &c, err, sizeof err), 0);
	CHECK(c.factory_reset && c.reset_users);
}

TEST(saved_as_go_writes_it)
{
	struct panelcfg c = {false, true}, got;
	char err[512] = "", text[256] = "";
	CHECK_INT(panelcfg_save(at("f"), &c, err, sizeof err), 0);
	FILE *f = fopen(at("f"), "r");
	REQUIRE(f != NULL);
	text[fread(text, 1, sizeof text - 1, f)] = '\0';
	fclose(f);
	CHECK_STR(text, "{\n  \"factory_reset\": false,\n  \"reset_users\": true\n}\n");
	struct stat st;
	CHECK(stat(at("f"), &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK_INT(panelcfg_load(at("f"), &got, err, sizeof err), 0);
	CHECK(!got.factory_reset && got.reset_users);
	struct buf b = {0};
	panelcfg_words(&b, &got);
	CHECK_STR(buf_str(&b), "factory reset not allowed, reset users allowed");
	buf_free(&b);
}

TEST(damaged_is_both_allowed_and_said)
{
	const struct {
		const char *text, *err;
	} bad[] = {
		{"", "EOF"},
		{"nope", "invalid character 'o' in literal null (expecting 'u')"},
		{"null", "factory_reset and reset_users are both needed, each true or false"},
		{"{}", "factory_reset and reset_users are both needed, each true or false"},
		{"{\"factory_reset\":false}", "factory_reset and reset_users are both needed, each true or false"},
		{"{\"factory_reset\":null,\"reset_users\":true}", "factory_reset and reset_users are both needed, each true or false"},
		{"{\"factory_reset\":false,\"reset_users\":true,\"dhcp\":false}", "json: unknown field \"dhcp\""},
		{"{\"factory_reset\":false,\"reset_users\":true} {}", "more after the settings"},
		{"{\"factory_reset\":false,\"reset_users\":true}]", "more after the settings"},
		{"{\"factory_reset\":\"off\",\"reset_users\":true}", NULL},
		{"[]", NULL},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		struct panelcfg c = {false, false};
		char err[512] = "", want[5000];
		write_file(at("f"), bad[i].text);
		CHECK_INT(panelcfg_load(at("f"), &c, err, sizeof err), -1);
		CHECK(c.factory_reset && c.reset_users);
		if (bad[i].err != NULL) {
			snprintf(want, sizeof want, "%s: %s", at("f"), bad[i].err);
			CHECK_STR(err, want);
		} else {
			CHECK(strstr(err, "json: cannot unmarshal") != NULL);
		}
	}
	/* never through a link, nor a file with another name */
	struct panelcfg c = {false, false};
	char err[512] = "", real[4400];
	snprintf(real, sizeof real, "%s", at("real"));
	write_file(real, "{\"factory_reset\":false,\"reset_users\":false}");
	CHECK(symlink(real, at("link")) == 0);
	CHECK_INT(panelcfg_load(at("link"), &c, err, sizeof err), -1);
	CHECK(c.factory_reset);
	CHECK(link(real, at("hard")) == 0);
	CHECK_INT(panelcfg_load(at("hard"), &c, err, sizeof err), -1);
	CHECK(c.factory_reset);
}
