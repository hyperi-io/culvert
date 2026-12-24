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
# A subnet behind a client has no record.
case "$2" in
    */*) exit 0 ;;
esac
record="/run/culvert-serials/$2"
# Removed first, so a failed write leaves no earlier client's record.
case "$1" in
    add | update)
        rm -f "$record"
        # shellcheck disable=SC2154  # OpenVPN sets both in the environment.
        printf '%s %s\n' "$tls_serial_hex_0" "$time_unix" >"$record"
        ;;
    delete) rm -f "$record" ;;
esac
exit 0
