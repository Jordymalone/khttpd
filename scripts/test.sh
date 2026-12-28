#!/usr/bin/env bash

KHTTPD_MOD=khttpd.ko

if [ "$EUID" -eq 0 ]
  then echo "Don't run this script as root"
  exit
fi

# load kHTTPd
sudo rmmod -f khttpd 2>/dev/null
sleep 1
sudo insmod $KHTTPD_MOD doc_root="$PWD"

# ".." above the doc root must be refused, not resolved
status=$(curl --path-as-is -s -o /dev/null -w '%{http_code}' http://localhost:8081/../)
[ "$status" = 404 ] || echo "FAIL: /../ returned $status, expected 404"

# run HTTP benchmarking
./htstress -n 100000 -c 1 -t 4 http://localhost:8081/

# epilogue
sudo rmmod khttpd
echo "Complete"
