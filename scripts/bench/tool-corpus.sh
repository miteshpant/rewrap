#!/usr/bin/env bash
# Adds samples made by the tools people use (openssl, ssh-keygen, keytool,
# gpg, age, zip) to a benchmark corpus, under DIR/made-by-tools, with their
# labels in DIR/labels-tools.json. Each label is decided here, when the
# file is written, never by running a scanner. Tools that are missing are
# skipped and listed in DIR/tools-skipped.txt.
#   scripts/bench/tool-corpus.sh DIR
set -euo pipefail
dir=$(cd "$1" && pwd)
out="$dir/made-by-tools"
rm -rf "$out"
mkdir -p "$out"/{keys,certificates,keystores,encrypted,look-alikes}
labels="$dir/labels-tools.json"
skipped="$dir/tools-skipped.txt"
: > "$skipped"
entries=()
have() { command -v "$1" >/dev/null 2>&1 || { echo "$1" >> "$skipped"; return 1; }; }
# pos CATEGORY PATH FORMAT QV NOTE / neg CATEGORY PATH NOTE
pos() { entries+=("{\"path\":\"made-by-tools/$2\",\"category\":\"$1 (tool-made)\",\"format\":\"$3\",\"quantum_vulnerable\":$4,\"note\":\"$5\"}"); }
neg() { entries+=("{\"path\":\"made-by-tools/$2\",\"category\":\"$1 (tool-made)\",\"negative\":true,\"quantum_vulnerable\":false,\"note\":\"$3\"}"); }
cd "$out"
export OPENSSL_CONF=/dev/null
printf '[req]\ndistinguished_name=dn\n[dn]\n' > ../req.cnf

if have openssl; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/server.key 2>/dev/null
  pos keys keys/server.key "Private key" true "openssl genpkey RSA-2048 (PKCS#8 PEM)"
  openssl genrsa -traditional -out keys/legacy.key 1024 2>/dev/null
  pos keys keys/legacy.key "Private key" true "openssl genrsa -traditional 1024 (PKCS#1 PEM)"
  openssl ecparam -name secp384r1 -genkey -out keys/ec.key 2>/dev/null
  pos keys keys/ec.key "Private key" true "openssl ecparam -genkey secp384r1 (EC PARAMETERS + SEC 1)"
  openssl genpkey -algorithm ED25519 -out keys/ed25519.pem 2>/dev/null
  pos keys keys/ed25519.pem "Private key" true "openssl genpkey ED25519"
  openssl pkey -in keys/server.key -aes256 -passout pass:benchmark -out keys/protected.key 2>/dev/null
  pos keys keys/protected.key "Private key" true "openssl pkey -aes256 (ENCRYPTED PRIVATE KEY)"
  openssl pkey -in keys/server.key -outform DER -out keys/server.der 2>/dev/null
  pos keys keys/server.der "Private key" true "PKCS#8 DER"

  openssl req -config ../req.cnf -x509 -key keys/server.key -subj /CN=www.example.com -days 365 -out certificates/www.crt 2>/dev/null
  pos certificates certificates/www.crt "X.509 certificate" true "openssl req -x509 RSA-2048 SHA-256"
  openssl req -config ../req.cnf -x509 -key keys/server.key -sha1 -subj /CN=old.example.com -days 365 -out certificates/sha1.crt 2>/dev/null
  pos certificates certificates/sha1.crt "X.509 certificate" true "SHA-1 signature"
  openssl x509 -in certificates/www.crt -outform DER -out certificates/www.cer
  pos certificates certificates/www.cer "X.509 certificate" true "DER .cer"
  openssl req -config ../req.cnf -new -key keys/ec.key -subj /CN=api.example.com -out certificates/api.csr 2>/dev/null
  pos certificates certificates/api.csr "Certificate request" true "ECDSA P-256 certificate signing request: the key pair a certificate will carry"

  openssl pkcs12 -export -inkey keys/server.key -in certificates/www.crt -passout pass:benchmark -out keystores/www.p12 2>/dev/null
  pos keystores keystores/www.p12 "PKCS#12 keystore" true "openssl pkcs12 -export"

  head -c 4096 /dev/urandom > look-alikes/random.bin
  neg look-alikes look-alikes/random.bin "random bytes"
  printf 'Paste your key between\n-----BEGIN RSA PRIVATE KEY-----\nand\n-----END RSA PRIVATE KEY-----\n' > look-alikes/INSTALL.md
  neg look-alikes look-alikes/INSTALL.md "instructions quoting PEM markers"
  openssl dgst -sha256 keys/server.key > look-alikes/server.key.sha256
  neg look-alikes look-alikes/server.key.sha256 "a checksum file named after a key"

  echo "payroll 2026" > ../plain.txt
  openssl enc -aes-256-cbc -pbkdf2 -pass pass:benchmark -in ../plain.txt -out encrypted/payroll.enc
  pos encrypted encrypted/payroll.enc "OpenSSL enc" false "openssl enc -aes-256-cbc -pbkdf2 (password-based)"
  openssl cms -encrypt -aes-256-cbc -in ../plain.txt -outform DER -out encrypted/payroll.p7m certificates/www.crt 2>/dev/null
  pos encrypted encrypted/payroll.p7m "CMS/S-MIME enveloped data" true "openssl cms -encrypt to RSA"
fi

if have ssh-keygen; then
  ssh-keygen -q -t rsa -b 3072 -N '' -C bench -f keys/id_rsa
  pos keys keys/id_rsa "OpenSSH private key" true "ssh-keygen -t rsa -b 3072, no passphrase"
  ssh-keygen -q -t ed25519 -N benchmark -C bench -f keys/id_ed25519
  pos keys keys/id_ed25519 "OpenSSH private key" true "ssh-keygen -t ed25519 with a passphrase"
  rm -f keys/id_rsa.pub keys/id_ed25519.pub
fi

if have keytool; then
  keytool -genkeypair -alias app -keyalg RSA -keysize 2048 -dname CN=app -validity 365 -storetype JKS \
    -keystore keystores/app.jks -storepass benchmark -keypass benchmark -noprompt >/dev/null 2>&1
  pos keystores keystores/app.jks "Java keystore" true "keytool JKS with an RSA-2048 key"
  keytool -genkeypair -alias svc -keyalg EC -groupname secp256r1 -dname CN=svc -validity 365 -storetype PKCS12 \
    -keystore keystores/svc.p12 -storepass benchmark -noprompt >/dev/null 2>&1
  pos keystores keystores/svc.p12 "PKCS#12 keystore" true "keytool PKCS12 with an EC P-256 key"
fi

if have gpg; then
  export GNUPGHOME="$dir/.gnupg"
  rm -rf "$GNUPGHOME"; mkdir -m 700 "$GNUPGHOME"
  gpg --batch --quiet --passphrase '' --quick-gen-key "Bench <bench@example.com>" rsa3072 cert,sign never 2>/dev/null
  fpr=$(gpg --batch --with-colons --list-keys bench@example.com | awk -F: '/^fpr/{print $10; exit}')
  gpg --batch --quiet --passphrase '' --quick-add-key "$fpr" rsa3072 encr never 2>/dev/null
  gpg --batch --quiet --armor --pinentry-mode loopback --passphrase '' --export-secret-keys bench@example.com > keys/bench-secret.asc
  pos keys keys/bench-secret.asc "OpenPGP key" true "gpg --export-secret-keys (RSA-3072)"
  gpg --batch --quiet --trust-model always --auto-key-locate local -r bench@example.com -o encrypted/payroll.txt.gpg -e ../plain.txt
  pos encrypted encrypted/payroll.txt.gpg "OpenPGP message" true "gpg -e to RSA-3072"
  rm -rf "$GNUPGHOME"
fi

if have age && have age-keygen; then
  age-keygen -o ../age-id.txt 2>/dev/null
  age -r "$(grep -o 'age1[0-9a-z]*' ../age-id.txt | head -1)" -o encrypted/backup.tar.age ../plain.txt
  pos encrypted encrypted/backup.tar.age "age" true "age -r X25519"
fi

if have zip; then
  (cd ../ && zip -q -P benchmark "$out/encrypted/export.zip" plain.txt)
  pos encrypted encrypted/export.zip "Encrypted ZIP" false "zip -P (ZipCrypto)"
fi

rm -f ../req.cnf ../plain.txt ../age-id.txt
(IFS=,; echo "[${entries[*]}]") | python3 -m json.tool > "$labels"
echo "$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$labels") tool-made samples; skipped tools: $(tr '\n' ' ' < "$skipped")"
