<!-- Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz -->

# Security policy

`erikwang2013/encryption-rust` is a cryptography component library: a flaw here can silently weaken every application that depends on it. Reports are welcome and will be taken seriously.

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

- Email **erik@erik.xyz** with the subject line `SECURITY: erikwang2013/encryption-rust`.
- Or use GitHub's [private vulnerability reporting](https://github.com/erikwang2013/encryption-rust/security/advisories/new).

Please include: affected version(s), what you observed, a minimal reproduction if you have one, and your assessment of impact. If you need an encrypted channel, say so in a first plain message.

You will get an acknowledgement, an assessment, and — if the report is confirmed — credit in the release notes unless you prefer otherwise.

## Supported versions

Fixes are released on the latest 0.x / 1.x line. Older tags are not maintained; upgrade to the newest release.

## Scope

In scope:

- Cryptographic weaknesses in the library's own code: subkey derivation (`HMAC-SHA256(key = master, msg = label)`), payload framing (`v1 | IV | tag/MAC | ciphertext`), padding handling, MAC/tag verification, key-length validation, hex parsing
- Flaws in how this crate wires the RustCrypto primitives: IV/nonce handling, unauthenticated decryption paths, padding-oracle exposure, constant-time verification
- Flaws in `EncryptionManagerFactory` key management (subkey truncation for SM4/ZUC, default-algorithm validation)
- Timing side channels in verification paths, and any way to make a failed decryption look successful

Out of scope:

- Weak keys, hard-coded secrets, or compromised environments in *your* application
- Choosing an unsuitable algorithm for your threat model (see the "安全建议" section of the README)
- Defects in the underlying RustCrypto crates (`aes-gcm`, `chacha20poly1305`, `sm2`, `sm3`, `sm4`, `hmac`, `sha2`, `hkdf`, `pbkdf2`, `zuc`) — report those upstream; if it affects this library, tell us too and we will track it here
- Missing features (e.g. no sign/verify API) — that is a feature request, use the issue tracker

## Known advisories in dependencies

- **RUSTSEC-2023-0071 — "Marvin" timing side channel in the `rsa` crate — resolved in 1.3.3.** `rsa` is upgraded from 0.9 to 0.10, the first upstream release containing the fix; the CI whitelist entry has been removed. `rsa-oaep-sha256` decrypt still goes through `decrypt_blinded` as defence in depth, and **for network-exposed settings prefer ECDH / X25519 / Ed25519 / ML-KEM** — treat RSA-OAEP as an interop / local-use tool.
- **Unmaintained-only warnings — `chrono`, `chrono-tz`, `chrono-tz-build` (RUSTSEC-2026-0543 / 0555 / 0559).** Informational warnings with no vulnerability attached. They enter only through the optional `bee-rust` integration (`bee_router` → `bee_template` → `tera` 1.20) and are absent from the default dependency graph; disabling `bee-rust` removes them. `cargo audit` reports them as warnings, not failures.

## Known limitations in this library

- **Factory derivation intermediates are not zeroized.** The README lists "密钥材质 Drop 清零" as a security default, and it holds for everything the encryptors *hold*: `Key<N>` (`src/key.rs`), the `EtmKeys` pair (cipher key + derived MAC key), and the cached block-cipher objects all zeroize their state on drop (their `zeroize` features are enabled in `Cargo.toml`). What cannot be scrubbed is the *transient* state inside two dependencies: `hkdf` 0.12 exposes no `zeroize` feature (only `std`), and `hmac` 0.12 exposes only `reset` / `std` — so the `Hkdf` struct's internal PRK copy and HMAC's ipad/opad pads are never wiped, and moved-from stack slots of the master-key copies cannot be guaranteed zeroed. Impact is bounded: it requires an attacker who can already read this process's freed heap, swap, or a core dump. If that is in your threat model, keep the master key in a KMS / HSM and derive on demand rather than long-lived in-process.

## What this library does not protect against

Transport security (use TLS), application-level authorisation, and key storage are outside its remit. Losing the master key means losing the data — there is no recovery path, by design.
