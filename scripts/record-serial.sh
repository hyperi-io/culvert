#!/bin/sh
#  Project:      culvert
#  File:         record-serial.sh
#  Purpose:      OpenVPN learn-address hook that notes each session's certificate serial
#  Language:     POSIX sh
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

# Arguments: add, update or delete, then the tunnel address. No strict mode:
# OpenVPN drops a client's address when this fails, so it always exits 0.
umask 022
case "$1 $2" in
    "add "*/* | "update "*/*) ;;
    "add "* | "update "*)
        # shellcheck disable=SC2154  # OpenVPN sets both in the environment.
        printf '%s %s\n' "$tls_serial_hex_0" "$time_unix" >"/run/culvert-serials/$2"
        ;;
esac
exit 0
