# Post-quantum migration

Changing the algorithm is the easy part: the hard part is knowing where the old one is, and what to change first. For each project Centinel gives you:

1. **An inventory** (`cbom.json`): each algorithm, where it is, what it is used for and whether it withstands a quantum attack.
2. **An order.** Encryption and key agreement come before signatures, because what is captured today can be read later. A forged signature needs the quantum computer to exist first.
3. **A plan by language**, with the library version that brings each new algorithm.
4. **The changes that are safe to make alone**, such as adding X25519MLKEM768 to the TLS configuration, and a [kit](#post-quantum-kit) for Python.

It reviews the software and infrastructure you give it. It does not open closed products from other vendors nor analyze traffic, and it knows nothing specific about payment networks such as SWIFT.

## How much time do you have?

The priority of quantum findings comes from Mosca's inequality: if the years your data must stay secret plus the years you will take to migrate exceed the years left until a capable quantum computer exists, you are already late. Adjust the three to your case; the year is an assumption, not a forecast:

```bash
centinel audit . --data-years 25 --migration-years 4 --crqc-year 2033
```

## Post-quantum kit

```bash
centinel pqc-kit ./my_package    # requires cryptography>=48
```

```python
from centinel_pqc import EncryptionKey, decrypt, encrypt

private = EncryptionKey.generate()
blob = encrypt(b"medical record", private.public(), context=b"patients/v1")

 `legacy` reads what was encrypted before migrating; new data is already written in the hybrid format
plaintext = decrypt(blob, [private], context=b"patients/v1", legacy=old_rsa_decrypt)
```

It implements no cryptography of its own: it uses HPKE (RFC 9180) with ML-KEM-768 + X25519 and AES-256-GCM, and Ed25519 + ML-DSA-65 signatures, from the `cryptography` library. Because it is hybrid, an attacker has to break both algorithms. Each message states its suite and its key, so you can rotate keys and change algorithms without losing data.

The module has not been externally audited. Commission an audit before protecting critical data with it.
