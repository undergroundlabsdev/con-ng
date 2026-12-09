# SPDX-License-Identifier: GPL-2.0-only
# Version helpers for select-versions.sh. Source this file; it defines functions only.

# check_version STRING: exit the shell unless STRING is a dotted number such as 6.18.66.
# Version strings come from web pages and end up in versions.env, which the shell and
# make both read, so nothing but digits and single dots may pass.
check_version() {
    case "$1" in
    '' | *[!0-9.]* | .* | *. | *..*)
        echo "refusing odd version string '$1'" >&2
        exit 1
        ;;
    esac
}

# version_le A B: true when version A is older than or equal to version B.
version_le() {
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]
}

# check_series STRING: exit the shell unless STRING is a Buildroot series: a four-digit
# year, a dot and a two-digit month, such as 2026.08.
check_series() {
    case "$1" in
    [0-9][0-9][0-9][0-9].[0-9][0-9]) ;;
    *)
        echo "refusing odd Buildroot series '$1' (want YEAR.MONTH, such as 2026.08)" >&2
        exit 1
        ;;
    esac
}
