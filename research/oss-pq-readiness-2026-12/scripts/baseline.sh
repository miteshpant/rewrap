#!/usr/bin/env bash
# Independent cross-check: a plain text search for well-known public-key crypto
# calls, written without looking at Rewrap's rules. Usage: baseline.sh <dir> <out.tsv>
d=$1; out=$2
pat='rsa\.(GenerateKey|GenerateMultiPrimeKey|EncryptPKCS1v15|EncryptOAEP|SignPKCS1v15|SignPSS)\(|ecdsa\.(GenerateKey|Sign|SignASN1)\(|ecdh\.(P256|P384|P521|X25519)\(\)|ed25519\.(GenerateKey|Sign|NewKeyFromSeed)\(|mlkem\.(GenerateKey768|GenerateKey1024)\(|'
pat+='rsa\.generate_private_key\(|ec\.generate_private_key\(|Ed25519PrivateKey\.generate\(|X25519PrivateKey\.generate\(|RSA\.generate\(|ECC\.generate\(|rsa\.newkeys\(|'
pat+='KeyPairGenerator\.getInstance\(|KeyAgreement\.getInstance\(|Cipher\.getInstance\("RSA|Signature\.getInstance\("[A-Za-z0-9]*with(RSA|ECDSA)|'
pat+='generateKeyPair(Sync)?\(|subtle\.generateKey\(|createECDH\(|publicEncrypt\(|privateDecrypt\(|createSign\(|pki\.rsa\.generateKeyPair\('
grep -rnoE --include='*.go' --include='*.py' --include='*.java' --include='*.kt' --include='*.js' --include='*.mjs' --include='*.cjs' --include='*.jsx' --include='*.ts' --include='*.tsx' \
  --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --exclude-dir=.venv --exclude-dir=venv \
  "$pat" "$d" 2>/dev/null | sed "s#^$d/##" > "$out"
grep -rlE --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor 'BEGIN ([A-Z]+ )?PRIVATE KEY' "$d" 2>/dev/null | sed "s#^$d/##" > "${out%.tsv}.pemkeys"
