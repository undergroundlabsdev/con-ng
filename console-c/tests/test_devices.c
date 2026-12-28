/* SPDX-License-Identifier: GPL-2.0-only */
/* devices: byte for byte Go's encoding/json of devices.Types (tests/fixtures/web/devices.json,
 * generator tools/opengear/fixture-gen/web), and each type's key and texts taken by
 * portcfg_validate, all of them at once (Go's TestCatalog). */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include "devices.h"
#include "gjdecode.h"
#include "portcfg.h"

TEST(as_go)
{
	struct buf b = {0};
	devices_json(&b);
	char *want = slurp(fixture("devices.json"), NULL);
	REQUIRE(want != NULL);
	CHECK_STR(buf_str(&b), want);
	free(want);
	buf_free(&b);
}

TEST(portcfg_takes_them)
{
	struct buf b = {0};
	devices_json(&b);
	int n = 0;
	for (const char *s = buf_str(&b); (s = strstr(s, "{\"key\":")) != NULL; s++, n++) {
		const char *key = s + 7, *def = strstr(s, "\"default\":["), *opt = strstr(s, "\"optional\":[");
		const char *end = strstr(opt, "]}"); /* no text holds this */
		REQUIRE(def != NULL && opt != NULL && end != NULL);
		/* both lists as the port's alerts */
		struct buf doc = {0};
		buf_adds(&doc, "{\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"device\":");
		buf_add(&doc, key, strcspn(key, ","));
		buf_adds(&doc, ",\"alerts\":[");
		const char *de = strstr(def, "],\"optional\"");
		buf_add(&doc, def + 11, (size_t)(de - def - 11));
		if (end > opt + 12)
			buf_adds(&doc, ",");
		buf_add(&doc, opt + 12, (size_t)(end - opt - 12));
		buf_adds(&doc, "]}");
		struct portcfg c;
		char err[300] = "";
		int rc = portcfg_decode(doc.p, doc.len, &c, err, sizeof err);
		if (!CHECK_INT(rc, 0))
			fprintf(stderr, "  %s: %s\n", buf_str(&doc), err);
		else {
			CHECK_INT(portcfg_validate(&c, err, sizeof err), 0);
			portcfg_free(&c, 1);
		}
		buf_free(&doc);
	}
	CHECK_INT(n, 16);
	buf_free(&b);
}
