# CLAUDE.md

Downstream **smoke-test demo** for the published `gmcrypto-core` crate (GM/T
SM2/SM3/SM4). Depends on the crates.io release exactly as an outside user would.

The full cross-agent contract (architectural principles, done criteria) lives in
[AGENTS.md](AGENTS.md). This file is the Claude Code summary; where they differ
on tooling, this file wins.

## Commands (from repo root)
```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test                                            # 1 unit test + 30 CLI smoke tests (29 on non-Unix)
cargo test --all-features                             # same tests under feature-gated build (separate CI step)
cargo run --example sm3_hashing                       # + hmac_and_kdf, sm2_sign_verify,
                                                      #   sm2_encrypt_decrypt, sm2_key_encoding, sm4_cbc_ctr
cargo run --features sm4-aead --example sm4_aead      # gated: SM4-GCM (single-shot)
cargo run --features sm4-aead --example sm4_ccm       # gated: SM4-CCM (12+16 / 13+8 nonce-tag shapes)
cargo run --features sm4-aead --example sm4_streaming # gated: SM4-GCM streaming (Sm4GcmEncryptor / Decryptor)
cargo run --features sm4-aead --example sm4_ccm_streaming # gated: SM4-CCM streaming (Sm4CcmEncryptor / Decryptor)
cargo run --features aead-traits --example sm4_aead_traits  # gated: RustCrypto aead 0.6 (Sm4Gcm / Sm4Ccm)
cargo run --features digest-traits --example sm3_digest_traits    # gated: RustCrypto digest 0.11 (Sm3 / HmacSm3)
cargo run --features cipher-traits --example sm4_cipher_traits    # gated: RustCrypto cipher 0.5 (Sm4Cipher)
cargo run --features sm2-key-exchange --example sm2_key_exchange  # gated: SM2 KX (GM/T 0003.3; confirmed + no-confirmation)
cargo run --features tlcp --example tlcp_key_schedule # gated: TLCP key schedule (GB/T 38636 PRF over HMAC-SM3)
cargo run --features tlcp --example tlcp_record       # gated: TLCP record protect/deprotect (SM4-CBC; +GCM under sm4-aead)
cargo run --features tlcp,x509 --example tlcp_chain   # gated: TLCP [sign, enc] certificate-pair verify
cargo run --features x509 --example x509_sm2          # gated: X.509-with-SM2 leaf parse + signature verify
cargo run --features sm4-xts  --example sm4_xts       # gated: SM4-XTS
cargo run -- tour                                     # CLI walkthrough of all primitives
./scripts/check-guide-snippets.sh                     # type-check every ```rust block in the guide (--all-features)
```

## Layout
- `src/lib.rs` — shared helpers (`encode_hex`/`decode_hex`/`sample_private_key`/
  `sample_public_key`/`os_rng`) + canonical demo fixtures as `pub const`:
  `DEMO_SM4_KEY/IV` (CBC), `DEMO_HMAC_KEY/MSG` (RFC 4231 inputs),
  `DEMO_PBKDF2_{PASSWORD,SALT,ITER,LEN}` (RFC 6070 inputs). CLI + examples both import these.
- `src/main.rs` — the CLI (`hash`/`hash-stdin`/`sign`/`sign-stdin`/`verify`/`verify-stdin`/
  `encrypt`/`decrypt`/`sm4-*`/`hmac`/`pbkdf2`/`key-info`/`tour`).
- `examples/data/` — public GM/T 0015 / TLCP certificate DERs (`x509_sm2`, `tlcp_chain`).
- `examples/` — 19 self-verifying cookbook examples; CI builds and runs them all.
  Default-feature: `sm3_hashing`, `hmac_and_kdf`, `sm2_sign_verify`, `sm2_encrypt_decrypt`,
  `sm2_key_encoding`, `sm4_cbc_ctr`. Gated: `sm4_aead`, `sm4_ccm`, `sm4_ccm_streaming`,
  `sm4_streaming` (`sm4-aead`);
  `sm4_aead_traits` (`aead-traits`); `sm3_digest_traits` (`digest-traits`); `sm4_cipher_traits`
  (`cipher-traits`); `sm2_key_exchange` (`sm2-key-exchange`); `tlcp_key_schedule`,
  `tlcp_record` (`tlcp`); `tlcp_chain` (`tlcp` + `x509`); `x509_sm2` (`x509`); `sm4_xts` (`sm4-xts`).

## Gotchas
- **Keep the pin exact:** `gmcrypto-core = "=1.21.1"` — never a path/workspace/git
  dep (it would defeat the published-crate smoke test).
- **Gated examples** need their feature flag (`sm4-aead` for `sm4_aead`/`sm4_ccm`/`sm4_ccm_streaming`/`sm4_streaming`,
  `aead-traits` for `sm4_aead_traits`, `digest-traits` for `sm3_digest_traits`, `cipher-traits` for
  `sm4_cipher_traits`, `sm2-key-exchange` for `sm2_key_exchange`, `tlcp` for
  `tlcp_key_schedule`/`tlcp_record`, `tlcp`+`x509` for `tlcp_chain`, `x509` for
  `x509_sm2`, `sm4-xts` for
  `sm4_xts`); the default build stays lean (no `gmcrypto-simd`). Lint with `--all-features` to cover them.
  `tlcp_record`'s SM4-GCM section additionally needs `sm4-aead` (a `#[cfg]` block); it's compiled under
  `--all-features` clippy and the example runs the CBC path under bare `tlcp`.
- **The three trait fits each need a companion crate:** gmcrypto-core re-exports none of `aead`,
  `digest`, or `cipher`, so the demo declares them itself — the only dependencies here that are
  neither `gmcrypto-core` nor an RNG crate. Two of the three feature selections are load-bearing
  rather than tidiness, and both were checked rather than assumed:
  `aead`'s `alloc` (the `Vec`-returning `aead::Aead` and `impl Buffer for Vec<u8>` sit behind it; **not**
  a default — those are `["rand_core"]`) and `digest`'s `mac` (all of `HmacSm3`'s trait surface sits
  behind it; **not** a default — that is `["block-api"]`). `cipher` declares no `default` feature at all,
  so its `default-features = false` is documentation. Verify with
  `cargo tree -e features -i <crate> --features <flag>`; `cargo tree` on the default build must show
  none of the three.
- **UFCS: required for `digest`/`cipher`, optional for `aead`.** `Sm3`, `HmacSm3` and `Sm4Cipher` carry
  inherent `new`/`update`/`finalize`/`encrypt_block` methods that win over the trait ones *and* differ in
  type (`[u8; 32]` vs `Output<Sm3>`; `&[u8; 16]` vs `&Array<u8, U16>`), so naming the trait is a
  requirement there. `Sm4Gcm`/`Sm4Ccm` have no inherent methods, so for `aead-traits` it is a legibility
  choice — don't document that one as a requirement.
- **All sample keys/IVs/passwords are public fixtures** — never production-safe.
- **No randomness in exact-output assertions** — assert round-trips/validity, not
  exact signatures/ciphertexts.
- **Fixture safety stencil:** every fixture site (in `src/lib.rs` consts and in example
  `let`-bindings) carries a 3-line canonical block:
  `// DEMO ONLY: <what> / // Production: <alternative> / // Reusing this risks: <failure mode>`.
  New fixtures should follow this shape; `grep -E 'DEMO ONLY:|Production:|Reusing this' src/ examples/`
  should always cover every fixed key/IV/nonce/salt/cert.
- **§9 safety anchors:** every `examples/*.rs` `//!` header carries one line like
  `//! Safety: §9 rule N. <Label>` pointing at `docs/using-gmcrypto-core.md` §9
  ("Doing crypto correctly"). The guide uses bare H3 numbering (`### 1. Randomness` …
  `### 7. Pick the right tool`) under H2 `## 9.` — NOT compound `§9.1` notation.
  If §9 sub-rules are reordered, run `grep -n "Safety: §9" examples/` and resync.
- **Tour feature-gated sections** use `#[cfg(feature = "...")]` blocks with `#[cfg(not(...))]`
  skip-line fallbacks; `tests/cli.rs::tour_prints_non_flaky_section_results` wraps the
  relevant assertions in `if cfg!(feature = "...") { … } else { … }` so the same test passes
  under both default and feature-gated (`--all-features`) builds.
- **CI** runs `cargo fmt --check`, clippy with `--all-features`, `cargo test` (default),
  `cargo test --all-features`, all 19 examples (gated ones each under their minimal)
  feature), both `check-doc-sync.sh` invocations, `check-example-sync.sh` (every
  `examples/*.rs` must appear in ci.yml, both READMEs, and CLAUDE.md), `check-guide-snippets.sh`,
  and `gitleaks detect`.
- **Guide snippets must type-check:** `scripts/check-guide-snippets.sh` wraps every ```rust block
  in `docs/using-gmcrypto-core.md` in its own `fn` behind a fixture prelude (the `DEMO_*` consts,
  `os_rng`/`sample_private_key`, a section-appropriate `key`, TLCP/X.509 fixtures) and
  `cargo check --all-features` runs it in a scratch crate under `target/guide-snippets/`. Blocks are
  fragments on purpose — use the prelude's names (`key`, `nonce`, `aad`, `plaintext`, `iv`, `msg`,
  `password`, `salt`, `public`, `d_a`/`p_b`, `client_keys`, `*_der` …) rather than inventing new ones,
  and add any genuinely new binding to the prelude in the script. Only `docs/using-gmcrypto-core.md`
  is read (the zh-CN blocks are byte-identical by `check-doc-sync.sh`). A block that must not be
  compiled can opt out with a ```rust,ignore fence, in both languages. `?` works in any block.

## Claude Code specifics
- Skills/superpowers come from your installed Claude plugins. The Codex-specific
  notes in AGENTS.md (`~/.codex/superpowers`, "restart Codex",
  `superpowers-codex bootstrap`) do not apply here.

## Bilingual docs (`.zh-CN.md` pairs)

- `docs/using-gmcrypto-core.md` ↔ `docs/using-gmcrypto-core.zh-CN.md` — keep code blocks byte-identical (CI enforces via `scripts/check-doc-sync.sh`).
- `README.md` ↔ `README.zh-CN.md` — also drift-checked by `scripts/check-doc-sync.sh`.
- Terminology lives in `docs/glossary.md` — single source of truth, no inline glosses.
- Substantive prose changes must ship both languages in the same PR, or add a `> ⚠️ 本节落后于英文版` banner until they catch up.
- Full policy: see `AGENTS.md` "Bilingual Documentation" section and `docs/superpowers/specs/2026-05-31-bilingual-docs-design.md`.
