# Provenance of specification vectors

The files in this directory are examples published in the specifications
below. They were extracted mechanically by
`../tools/extract_spec_vectors.py` from the plain-text or HTML rendering of
each document; line wrapping was removed and nothing else was changed.

| Directory | Source | Sections | Used for |
|---|---|---|---|
| `rfc7515/` | RFC 7515, JSON Web Signature. https://www.rfc-editor.org/rfc/rfc7515.txt | A.2 (RS256), A.3 (ES256) | JWS verification |
| `rfc8037/` | RFC 8037, CFRG Elliptic Curves in JOSE. https://www.rfc-editor.org/rfc/rfc8037.txt | A.4 (Ed25519) | EdDSA verification |
| `rfc9901/` | RFC 9901, Selective Disclosure for JWTs. https://www.rfc-editor.org/rfc/rfc9901.txt | 5.1, 5.2, A.1, A.2, A.3, A.4; issuer key from A.5 | Disclosure processing, Key Binding, SD-JWT VC |
| `w3c-vc-di-eddsa/` | Data Integrity EdDSA Cryptosuites v1.0, W3C Recommendation. https://www.w3.org/TR/vc-di-eddsa/ | B.3 (eddsa-jcs-2022) | JCS canonicalization and proof verification |

`*.processed.json` files are the "processed payload" the specification
prints for the corresponding presentation; the tests require vchecklib to
reconstruct exactly that payload.

## Reproducing

```console
$ mkdir specs && cd specs
$ curl -O https://www.rfc-editor.org/rfc/rfc7515.txt
$ curl -O https://www.rfc-editor.org/rfc/rfc8037.txt
$ curl -O https://www.rfc-editor.org/rfc/rfc9901.txt
$ curl -o vc-di-eddsa.html https://www.w3.org/TR/vc-di-eddsa/
$ python3 ../test-vectors/tools/extract_spec_vectors.py . ../test-vectors/spec
```

## Rights

RFC text is published by the IETF Trust; code components and examples in
RFCs may be reused under the Revised BSD License described in the IETF
Trust Legal Provisions. The W3C example is reproduced under the W3C Software
and Document License. These files are included solely as conformance test
inputs.
