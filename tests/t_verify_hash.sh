#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the option parser without starting a VPN connection.
set -eu
openvpn="${openvpn:-${top_builddir:-..}/src/openvpn/openvpn}"
sha1=00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33
sha256=$sha1:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff

reject_mixed()
{
    if output=$("$openvpn" "$@" --show-ciphers 2>&1); then
        echo "Accepted mixed --verify-hash algorithms"
        exit 1
    fi
    printf '%s\n' "$output" | grep -qF 'All --verify-hash entries must use the same algorithm'
}

reject_mixed --verify-hash "$sha1" SHA1 --verify-hash "$sha256" SHA256
reject_mixed --verify-hash "$sha256" SHA256 --verify-hash "$sha1" SHA1
reject_mixed --config stdin <<EOF
verify-hash $sha1
<verify-hash>
$sha256
</verify-hash>
EOF
"$openvpn" --verify-hash "$sha1" --verify-hash "$sha1" SHA1 --show-ciphers >/dev/null
"$openvpn" --verify-hash "$sha256" SHA256 --verify-hash "$sha256" SHA256 --show-ciphers >/dev/null
