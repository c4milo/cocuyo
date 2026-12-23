# The roots of this host's system store, by common name. The DoT, DoQ and DoH live checks source this
# file, and give it the directory `out`, where they keep what they make.
#
# On macOS the store is the keychain of the system's roots, which `security` reads. On Linux it is
# the directory of ca-certificates, /etc/ssl/certs, with one PEM file for each root.

# Prints the PEM of the root whose common name is `$1`, or nothing when the store does not hold it.
root_store_pem() {
    if [ "$(uname -s)" = Darwin ]; then
        security find-certificate -a -c "$1" -p \
            /System/Library/Keychains/SystemRootCertificates.keychain
        return
    fi
    for each in /etc/ssl/certs/*.pem; do
        if openssl x509 -in "$each" -noout -subject -nameopt multiline 2>/dev/null |
            sed -n 's/^ *commonName *= //p' | grep -qxF "$1"; then
            cat "$each"
            return
        fi
    done
}

# Writes the root whose common name is `$1` as DER, to `$out/$2.der`. A name that the store does not
# hold stops the check here, by that name.
root_der() {
    root_store_pem "$1" | openssl x509 -outform DER -out "$out/$2.der" 2>/dev/null ||
        { echo "NO ROOT named $1 in the store of this host" >&2; exit 1; }
}
