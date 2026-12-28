#!/bin/sh
# Checks the jail itself, with a build that has no mixnet: nothing may get out.
#   cargo build --no-default-features && tests/sealed.sh target/debug/mixjail
set -u
jail="$1 run --quiet --"
bad=0
expect() { # what, wanted, got
    if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: wanted '$2', got '$3'"; bad=1; fi
}
inside() { $jail sh -c "$1" 2>/dev/null; }

expect "only loopback and the tunnel exist" "lo mix0 " "$(inside 'tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d " " | tr "\n" " "')"
expect "the one IPv4 route is the tunnel" "mix0" "$(inside 'tail -n +2 /proc/net/route | cut -f1')"
expect "a web request gets no answer" "28" "$(inside 'curl -s -m 4 http://1.1.1.1 >/dev/null; echo $?')"
expect "so does one from a child with an empty environment" "28" "$(inside 'env -i /bin/sh -c "curl -s -m 4 http://1.1.1.1 >/dev/null; echo \$?"')"
expect "IPv6 has no route" "7" "$(inside 'curl -s -m 4 "http://[2606:4700:4700::1111]" >/dev/null; echo $?')"
expect "no host service's socket is left in /run" "0" "$(inside 'find /run -type s | wc -l')"
expect "DNS points at the tunnel" "nameserver 1.1.1.1" "$(inside 'head -1 /etc/resolv.conf')"
expect "the program keeps its user" "$(id -u)" "$(inside 'id -u')"
expect "the program has no capabilities" "0000000000000000" "$(inside 'sed -n "s/^CapEff:.//p" /proc/self/status')"
expect "loopback works inside" "0" "$(inside 'python3 -c "
import socket
s = socket.create_server((\"127.0.0.1\", 0)); socket.create_connection(s.getsockname())"; echo $?')"
expect "the exit code is the program's" "7" "$($jail sh -c 'exit 7' 2>/dev/null; echo $?)"
expect "a missing program gives 127" "127" "$($jail /no/such/program 2>/dev/null; echo $?)"
expect "the host's DNS file is untouched" "" "$(grep -s mixjail /etc/resolv.conf)"
exit $bad
