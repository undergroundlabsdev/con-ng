/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_pam_console.sh's login: the calls BusyBox login makes of PAM (loginutils/login.c, with
 * LOGIN_SESSION_AS_CHILD), for one try.
 *
 *   pam_console_login CONFDIR USER PASSWORD     "shell" (status 0) or "refused" (1)
 */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
	struct pam_response *r = calloc((size_t)n, sizeof *r);
	int i;

	for (i = 0; r && i < n; i++)
		if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF)
			r[i].resp = strdup(data);
	*resp = r;
	return r ? PAM_SUCCESS : PAM_BUF_ERR;
}

int main(int argc, char **argv)
{
	struct pam_conv c = {conv, NULL};
	pam_handle_t *h;
	int rc;

	if (argc != 4)
		return 2;
	c.appdata_ptr = argv[3];
	if (pam_start_confdir("login", argv[2], &c, argv[1], &h) != PAM_SUCCESS)
		return 2;
	pam_set_item(h, PAM_TTY, "ttyAM0");
	rc = pam_authenticate(h, 0);
	if (rc == PAM_SUCCESS)
		rc = pam_acct_mgmt(h, 0);
	if (rc == PAM_SUCCESS)
		rc = pam_open_session(h, 0);
	if (rc == PAM_SUCCESS)
		rc = pam_setcred(h, PAM_ESTABLISH_CRED);
	puts(rc == PAM_SUCCESS ? "shell" : "refused");
	fflush(stdout); /* what follows is the logout, or the end of a refused try */
	pam_setcred(h, PAM_DELETE_CRED);
	pam_end(h, pam_close_session(h, 0));
	return rc == PAM_SUCCESS ? 0 : 1;
}
