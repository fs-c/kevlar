#!/bin/sh
# A client for --client (see tests/CMakeLists.txt): it starts a process once DriverEntry returned,
# ends it after the outcome reported its pid, and sends a line that is not a step.
read -r ready
case "$ready" in *'"event":"driver_entry"'*'"status":"0x0"'*) ;; *) exit 1 ;; esac
echo "process-start client.exe pid=0x3000 tid=0x3004"
read -r outcome
case "$outcome" in *'"source":"client"'*'"pid":12288'*) echo "+0.5 process-exit 0x3000" ;; esac
read -r outcome
echo "nonsense"
read -r error
case "$error" in *'"event":"error","line":3'*) echo "process-exit 0x3000" ;; esac
read -r outcome
