# Rewrap Java SDK

Java SDK for [Rewrap](https://github.com/miteshpant/rewrap): encrypt by policy
with hybrid X25519 + ML-KEM-768 and upgrade ciphertexts later without
re-encrypting them. Reads and writes the same files and keyrings as the Go
CLI and the Python and TypeScript SDKs. Java 17+, Bouncy Castle for ML-KEM and
X25519, the JDK for AES-GCM, SHA3 and HMAC.

> **Not on Maven Central yet.** Build and install it locally with
> `cd sdk/java && mvn install`, then use the coordinates below.

```xml
<dependency>
  <groupId>io.github.miteshpant</groupId>
  <artifactId>rewrap-sdk</artifactId>
  <version>0.2.0</version>
</dependency>
```

```java
Keyring kr = Keyring.open();                 // ~/.rewrap/keyring.json (or $REWRAP_KEYRING)
Client c = new Client(kr);
byte[] ct = c.encrypt(record, "pq-hybrid-25y");
byte[] pt = c.decrypt(ct);
byte[] upgraded = c.rewrap(ct, "pq-hybrid");  // header-only
```

Lower level: `Rwp.encrypt / decrypt / rewrap / readHeader` with
`KemRecipient` and `KemIdentity`. Tests run the shared vectors in
`spec/vectors/` and, with `REWRAP_BIN` set, round-trip through the Go CLI.

License: Apache-2.0.
