#!/bin/bash
# Loads nft-asn output into a throwaway network namespace and sends real packets.
# No root needed where unprivileged user namespaces are allowed; never touches the host ruleset.
set -euo pipefail

if [ -z "${IN_NETNS:-}" ]; then
    if [ "$(id -u)" = 0 ]; then flags=-n; else flags=-Urn; fi
    IN_NETNS=1 exec unshare "$flags" "$0"
fi

tool="$(dirname "$0")/../asn/nft-asn"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# iptoasn TSV with an overlapping and an adjacent range; project CSV with the same layout as update-asndata.sh
printf '%s\t%s\t%s\tZZ\ttest\n' \
    192.0.2.0 192.0.2.127 64500  192.0.2.64 192.0.2.200 64500  192.0.2.201 192.0.2.255 64500 \
    2001:db8:1:: 2001:db8:1::ffff 64500  198.51.100.0 198.51.100.255 64501  2001:db8:2:: 2001:db8:2::ffff 64502 > "$tmp/data.tsv"
gzip -k "$tmp/data.tsv"
echo '"203.0.113.0","203.0.113.255","3405803776","3405804031","4200000000","4200000000"' > "$tmp/data.csv"

"$tool" -f "$tmp/data.tsv.gz" AS64500 | nft -f -
nft list set inet asn as64500_v4 | grep -qF 'elements = { 192.0.2.0/24 }' || fail "ranges not merged"
"$tool" -f "$tmp/data.csv" AS4200000000 | nft -f -
nft list set inet asn as4200000000_v4 | grep -qF 203.0.113.0/24 || fail "CSV input"

nft add chain inet asn input '{ type filter hook input priority 0; }'
nft add rule inet asn input udp dport 9 ip saddr @as64500_v4 counter
nft add rule inet asn input udp dport 9 ip6 saddr @as64500_v6 counter
ip link set lo up
for a in 192.0.2.1/32 198.51.100.1/32; do ip addr add "$a" dev lo; done
ip addr add 2001:db8:1::1/128 dev lo nodad
for a in 192.0.2.1 198.51.100.1 2001:db8:1::1; do
    python3 -c 'import socket,sys; a=sys.argv[1]; s=socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_DGRAM); s.bind((a,0)); s.sendto(b"x",(a,9))' "$a"
done
[ "$(nft list chain inet asn input | grep -c 'counter packets 1 ')" = 2 ] || fail "packet match"

# refresh keeps rules and is repeatable
"$tool" -f "$tmp/data.tsv" 64500 | nft -f -
[ "$(nft list chain inet asn input | grep -c saddr)" = 2 ] || fail "refresh dropped rules"

# failures print nothing, so a pipe into nft changes nothing
for args in 'AS65000' 'AS0' 'AS64500 -t inet;flush'; do
    # shellcheck disable=SC2086
    if out=$("$tool" -f "$tmp/data.tsv" $args 2>/dev/null) || [ -n "$out" ]; then fail "accepted: $args"; fi
done
# an IPv6-only ASN has nothing for an IPv4 table
if out=$("$tool" -f "$tmp/data.tsv" -t "ip asn" 64502 2>/dev/null) || [ -n "$out" ]; then fail "emptied IPv4 set"; fi
"$tool" -f "$tmp/data.tsv" -t "ip6 asn" 64502 | nft -f - || fail "IPv6 table"
head -c 40 "$tmp/data.tsv.gz" > "$tmp/cut.gz"
if "$tool" -f "$tmp/cut.gz" 64500 >/dev/null 2>&1; then fail "accepted truncated gzip"; fi

echo "PASS: nft-asn"
