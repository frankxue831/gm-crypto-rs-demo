use std::io::Write;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_gm-crypto-rs-demo");

// ---------------------------------------------------------------------------
// SM2 wire-format KAT vectors
// ---------------------------------------------------------------------------
// Captured once against the GB/T 32918.2 Appendix-A sample keypair (see
// `SAMPLE_PRIVATE_KEY_HEX` in `src/lib.rs`). SM2 sign / encrypt are
// randomized, so we cannot pin sig / ciphertext *output* bytes — but verify
// and decrypt are deterministic given inputs. Pinning these inputs guards
// the upstream wire format: any byte-level drift in DER framing, the Z-value
// computation, the ASN.1 schema, the KDF, or the curve math will flip
// `verify` from "valid" to "invalid" or break decrypt round-trip.
//
// To regenerate (only if gmcrypto-core ships a deliberate wire-format change
// in a future major version):
//   cargo run --quiet -- sign 'hello sdk'                       > KAT_SIG_DEFAULT
//   cargo run --quiet -- sign 'hello sdk' --id 'alice@example' > KAT_SIG_ALICE
//   cargo run --quiet -- encrypt 'hello sdk'                    > KAT_CIPHERTEXT
const KAT_MESSAGE: &str = "hello sdk";
const KAT_SIGNER_ID_ALICE: &str = "alice@example";
const KAT_SIG_DEFAULT: &str = "3045022030215cef824e8492c4208946988106e085af40a6ad7341b3b42209c8d2fd67a0022100f8ff88484cab5394d2ad574765df1eb554119ff4e823b589c7652a9c3b68ca30";
const KAT_SIG_ALICE: &str = "3046022100d441c15104c61745a54ced3c3753ac17e4dc97c182fc6b532d4c5c25ccffcf56022100c0e52c481ff88d394dc0c0a4e37a40a84491e105b192235eec88c245067ace81";
const KAT_CIPHERTEXT: &str = "3073022100f78d7ede80220a946584b48cbddef94153c89b6fbaea99286864da3e0a0f0503022100f9f02ee5dfa0e638da8140669de493771ed2572bbf3c0acea9cef7b60edd419904201e32fcb97e8e3d2666bbea1c86d14e3809376c2888865e9c7359e4931bbec8b604090821dc6f499a8a1334";

fn run(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().expect("run demo")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

#[test]
fn hash_prints_known_sm3_digest() {
    let output = run(&["hash", "abc"]);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0\n"
    );
}

fn run_with_stdin(args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run demo");
    let written = child.stdin.take().expect("piped stdin").write_all(input);
    let output = child.wait_with_output().expect("wait for demo");
    written.expect("write stdin");
    output
}

// Expected SM3 digests were computed independently with Python's hashlib.
fn assert_stdin_hash(input: &[u8], expected: &str) {
    let output = run_with_stdin(&["hash-stdin"], input);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(output.stderr.is_empty(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), format!("{expected}\n"));
}

#[test]
fn hash_stdin_prints_known_sm3_digest() {
    assert_stdin_hash(
        b"abc",
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
    );
}

#[test]
fn hash_stdin_accepts_empty_input() {
    assert_stdin_hash(
        b"",
        "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
    );
}

#[test]
fn hash_stdin_includes_the_trailing_newline() {
    assert_stdin_hash(
        b"abc\n",
        "12d4e804e1fcfdc181ed383aa07ba76cc69d8aedcbb7742d6e28ff4fb7776c34",
    );
}

#[test]
fn hash_stdin_preserves_nul_and_invalid_utf8() {
    assert_stdin_hash(
        b"\x00\xff\x80abc\x00",
        "a84cd80100bbe6dc767ac3783bef78acccf452f9179a3f04dd52a1cf676059cf",
    );
}

#[test]
fn hash_stdin_reads_multiple_buffers_and_a_partial_tail() {
    let mut input = b"0123456789abcdef".repeat(4096);
    input.extend_from_slice(b"end");
    assert_stdin_hash(
        &input,
        "d435dc62fe499a2872f77acb5369ea4b8991f49c84dc35ecdc3eea485f17cc83",
    );
}

#[test]
fn hash_stdin_rejects_extra_arguments_and_shows_usage() {
    let output = run(&["hash-stdin", "abc"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let err = stderr(&output);
    assert!(
        err.contains("unknown or invalid command: hash-stdin"),
        "stderr: {err}"
    );
    assert!(
        err.lines()
            .any(|line| line.trim() == "gm-crypto-rs-demo hash-stdin"),
        "stderr: {err}"
    );
}

// On Unix a directory makes premature reads fail. Elsewhere, use the default EOF.
fn run_with_unreadable_stdin(args: &[&str]) -> std::process::Output {
    let mut command = Command::new(BIN);
    command.args(args);
    #[cfg(unix)]
    command.stdin(std::fs::File::open(".").expect("open directory"));
    command.output().expect("run demo")
}

#[cfg(unix)]
#[test]
fn stdin_commands_report_read_errors_without_output() {
    for args in [
        &["hash-stdin"][..],
        &["sign-stdin"],
        &["verify-stdin", KAT_SIG_DEFAULT],
    ] {
        let output = run_with_unreadable_stdin(args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let err = stderr(&output);
        assert!(err.starts_with("failed to read stdin: "), "stderr: {err}");
    }
}

#[test]
fn hash_keeps_dash_and_stdin_flag_literal() {
    for (message, expected) in [
        (
            "-",
            "22c248e4ba473e55202eba0ead7072491fc9154f517a10b29b880fd7d5101d07",
        ),
        (
            "--stdin",
            "a71b0bac9ac208202494df49d08fafdc238ac98c57418850111dea02dc19fc66",
        ),
    ] {
        let output = run(&["hash", message]);
        assert!(output.status.success(), "stderr: {}", stderr(&output));
        assert_eq!(stdout(&output), format!("{expected}\n"));
    }
}

#[test]
fn sign_and_verify_accept_custom_signer_id() {
    let signed = run(&["sign", "hello", "--id", "alice@example"]);
    assert!(signed.status.success(), "stderr: {}", stderr(&signed));
    let sig_hex = stdout(&signed);
    let sig_hex = sig_hex.trim();

    let verified = run(&["verify", "hello", sig_hex, "--id", "alice@example"]);
    assert!(verified.status.success(), "stderr: {}", stderr(&verified));
    assert_eq!(stdout(&verified), "valid\n");

    let wrong_id = run(&["verify", "hello", sig_hex, "--id", "bob@example"]);
    assert!(!wrong_id.status.success());
    assert_eq!(stdout(&wrong_id), "invalid\n");
}

fn signature_hex(output: std::process::Output) -> String {
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(output.stderr.is_empty());
    let mut sig = stdout(&output);
    assert_eq!(sig.pop(), Some('\n'));
    assert!(sig.starts_with("30"));
    assert!(sig.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    sig
}

fn assert_valid(output: std::process::Output) {
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), "valid\n");
    assert!(output.stderr.is_empty());
}

fn assert_invalid(output: std::process::Output) {
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), "invalid\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn sm2_stdin_round_trips_raw_bytes_and_rejects_tampering() {
    let mut large = b"0123456789abcdef".repeat(4096);
    large.extend_from_slice(b"end");
    for (input, tampered) in [
        (b"".as_slice(), b"x".as_slice()),
        (b"hello\n", b"hello"),
        (b"\x00\xff\x80", b"\x00\xfe\x80"),
        (&large, &large[..large.len() - 1]),
    ] {
        let sig = signature_hex(run_with_stdin(&["sign-stdin"], input));
        assert_valid(run_with_stdin(&["verify-stdin", &sig], input));
        assert_invalid(run_with_stdin(&["verify-stdin", &sig], tampered));
    }
}

#[test]
fn sm2_stdin_interoperates_with_literal_messages_and_custom_ids() {
    // 20 KiB spans two 8 KiB buffers and a partial tail, and fits in Windows argv.
    let large = "0123456789".repeat(2048);
    for message in ["-", "--stdin", &large] {
        let sig = signature_hex(run(&["sign", message]));
        assert_valid(run_with_stdin(&["verify-stdin", &sig], message.as_bytes()));

        let sig = signature_hex(run_with_stdin(&["sign-stdin"], message.as_bytes()));
        assert_valid(run(&["verify", message, &sig]));
    }

    let id = KAT_SIGNER_ID_ALICE;
    let sig = signature_hex(run_with_stdin(&["sign-stdin", "--id", id], b"hello\n"));
    assert_valid(run(&["verify", "hello\n", &sig, "--id", id]));
    assert_invalid(run(&["verify", "hello\n", &sig]));
}

#[test]
fn verify_stdin_accepts_pinned_kat_signatures_and_rejects_a_wrong_id() {
    let input = KAT_MESSAGE.as_bytes();
    assert_valid(run_with_stdin(&["verify-stdin", KAT_SIG_DEFAULT], input));
    assert_valid(run_with_stdin(
        &["verify-stdin", KAT_SIG_ALICE, "--id", KAT_SIGNER_ID_ALICE],
        input,
    ));
    assert_invalid(run_with_stdin(
        &["verify-stdin", KAT_SIG_ALICE, "--id", "bob@example"],
        input,
    ));
}

#[test]
fn sm2_stdin_rejects_bad_arguments_and_shows_usage_before_reading() {
    for args in [
        &["sign-stdin", "message"][..],
        &["sign-stdin", "--id"],
        &["sign-stdin", "--wrong", "alice"],
        &["verify-stdin"],
        &["verify-stdin", KAT_SIG_DEFAULT, "--id"],
        &["verify-stdin", KAT_SIG_DEFAULT, "--wrong", "alice"],
    ] {
        let output = run_with_unreadable_stdin(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let err = stderr(&output);
        assert!(err.starts_with(&format!("unknown or invalid command: {}", args[0])));
        assert!(err.contains("gm-crypto-rs-demo sign-stdin [--id <signer-id>]"));
        assert!(
            err.contains("gm-crypto-rs-demo verify-stdin <der-signature-hex> [--id <signer-id>]")
        );
    }
}

#[test]
fn verify_stdin_rejects_bad_hex_before_reading() {
    for (hex, error) in [
        ("zz", "invalid hex character: z"),
        ("a", "hex input must have an even number of characters"),
    ] {
        let output = run_with_unreadable_stdin(&["verify-stdin", hex]);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(stderr(&output).starts_with(error));
    }
}

#[test]
fn sm2_stdin_rejects_oversized_signer_ids_before_reading() {
    let id = "a".repeat(8192);
    let signed = run_with_unreadable_stdin(&["sign-stdin", "--id", &id]);
    assert_eq!(signed.status.code(), Some(2));
    assert!(signed.stdout.is_empty());
    assert!(stderr(&signed).starts_with("signing failed\n"));
    assert_invalid(run_with_unreadable_stdin(&[
        "verify-stdin",
        KAT_SIG_DEFAULT,
        "--id",
        &id,
    ]));
}

#[test]
fn key_info_prints_labeled_public_key_formats() {
    let output = run(&["key-info"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);

    assert!(out.contains("sample public key"));
    assert!(out.contains("sec1-uncompressed-hex: 04"));
    assert!(out.contains("spki-der-hex: 30"));
    assert!(out.contains("spki-pem:"));
    assert!(out.contains("-----BEGIN PUBLIC KEY-----"));
}

#[test]
fn sm2_encrypt_decrypt_round_trips_message() {
    let encrypted = run(&["encrypt", "secret message"]);
    assert!(encrypted.status.success(), "stderr: {}", stderr(&encrypted));
    let ciphertext_hex = stdout(&encrypted);
    let ciphertext_hex = ciphertext_hex.trim();
    assert!(!ciphertext_hex.is_empty());

    let decrypted = run(&["decrypt", ciphertext_hex]);
    assert!(decrypted.status.success(), "stderr: {}", stderr(&decrypted));
    assert_eq!(stdout(&decrypted), "secret message\n");
}

#[test]
fn sm4_encrypt_decrypt_round_trips_message() {
    let encrypted = run(&["sm4-encrypt", "bulk data"]);
    assert!(encrypted.status.success(), "stderr: {}", stderr(&encrypted));
    let ciphertext_hex = stdout(&encrypted);
    let ciphertext_hex = ciphertext_hex.trim();
    assert!(!ciphertext_hex.is_empty());

    let decrypted = run(&["sm4-decrypt", ciphertext_hex]);
    assert!(decrypted.status.success(), "stderr: {}", stderr(&decrypted));
    assert_eq!(stdout(&decrypted), "bulk data\n");
}

#[test]
fn hmac_and_pbkdf2_print_known_outputs() {
    let hmac = run(&[
        "hmac",
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "Hi There",
    ]);
    assert!(hmac.status.success(), "stderr: {}", stderr(&hmac));
    assert_eq!(
        stdout(&hmac),
        "51b00d1fb49832bfb01c3ce27848e59f871d9ba938dc563b338ca964755cce70\n"
    );

    let pbkdf2 = run(&["pbkdf2", "password", "73616c74", "10000", "32"]);
    assert!(pbkdf2.status.success(), "stderr: {}", stderr(&pbkdf2));
    assert_eq!(
        stdout(&pbkdf2),
        "738c8c432372d98a73350bc252209e4cf2acdde7cc816730b9812bdfd55c1265\n"
    );
}

#[test]
fn tour_prints_non_flaky_section_results() {
    let output = run(&["tour"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);

    // Section headers, in the new canonical order. `contains` only -- the test
    // does not enforce ordering, but every label must appear verbatim.
    for label in [
        "== SM3 hash ==",
        "== HMAC-SM3 ==",
        "== PBKDF2-HMAC-SM3 ==",
        "== SM2 key info ==",
        "== SM2 sign/verify ==",
        "== SM2 encrypt/decrypt ==",
        "== SM4-CBC ==",
        "== What else? ==",
    ] {
        assert!(out.contains(label), "missing label {label}: {out}");
    }

    // Deterministic byte values (HMAC and PBKDF2 outputs are SM3-keyed and
    // pinned in `hmac_and_pbkdf2_print_known_outputs` -- same inputs here).
    assert!(out.contains("tag: 51b00d1fb49832bfb01c3ce27848e59f871d9ba938dc563b338ca964755cce70"));
    assert!(out
        .contains("derived-key: 738c8c432372d98a73350bc252209e4cf2acdde7cc816730b9812bdfd55c1265"));

    // SM2 sign/verify scaffolding (deterministic structure; we do NOT pin sig
    // bytes -- SM2 signing is randomized, which the tour now demonstrates).
    assert!(out.contains("signer-z (default id): "));
    assert!(out.contains("signature-1-der-hex: "));
    assert!(out.contains("signature-2-der-hex: "));
    assert!(out.contains("verify default id: valid"));
    assert!(out.contains("verify tampered message: invalid"));
    assert!(out.contains("sm2 decrypted: hello sdk"));
    assert!(out.contains("sm4 decrypted: hello sdk"));

    // SM4-GCM / SM4-XTS sections render different content depending on the
    // feature flags this test crate was compiled with.
    if cfg!(feature = "sm4-aead") {
        assert!(out.contains("== SM4-GCM ==\n"));
        assert!(out.contains("sm4-gcm decrypted: hello sdk"));
    } else {
        assert!(out.contains("== SM4-GCM ==  (skipped -- rebuild with --features sm4-aead)"));
    }
    if cfg!(feature = "sm4-xts") {
        assert!(out.contains("== SM4-XTS ==\n"));
        // XTS data unit must be >= 16 bytes, so the tour uses a longer plaintext
        // than the SM4-CBC section ("hello sdk" is only 9 bytes).
        assert!(out.contains("sm4-xts decrypted: a disk sector worth of bytes to encrypt!"));
    } else {
        assert!(out.contains("== SM4-XTS ==  (skipped -- rebuild with --features sm4-xts)"));
    }

    // Epilogue pointers.
    assert!(out.contains("PKCS#8 / encrypted PKCS#8:  cargo run --example sm2_key_encoding"));
    assert!(out
        .contains("SM4-GCM (AEAD):             cargo run --features sm4-aead --example sm4_aead"));
    assert!(out.contains(
        "SM4-CCM streaming:          cargo run --features sm4-aead --example sm4_ccm_streaming"
    ));
    assert!(
        out.contains("SM4-XTS:                    cargo run --features sm4-xts  --example sm4_xts")
    );
    assert!(
        out.contains("X.509 SM2 leaf:             cargo run --features x509 --example x509_sm2")
    );
    assert!(out.contains(
        "TLCP cert pair:             cargo run --features tlcp,x509 --example tlcp_chain"
    ));
    assert!(out.contains("Production safety:          docs/using-gmcrypto-core.md \u{a7}9"));
}

#[test]
fn sign_output_verifies_and_rejects_tampering() {
    let signed = run(&["sign", "hello"]);
    assert!(
        signed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let sig_hex = String::from_utf8(signed.stdout).expect("utf8 signature");
    let sig_hex = sig_hex.trim();
    assert!(!sig_hex.is_empty());

    let verified = run(&["verify", "hello", sig_hex]);
    assert!(
        verified.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(
        String::from_utf8(verified.stdout).expect("utf8 stdout"),
        "valid\n"
    );

    let tampered = run(&["verify", "tampered", sig_hex]);
    assert!(!tampered.status.success());
    assert_eq!(
        String::from_utf8(tampered.stdout).expect("utf8 stdout"),
        "invalid\n"
    );
}

#[test]
fn empty_argv_prints_missing_command_and_usage() {
    let output = run(&[]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("missing command"), "stderr: {err}");
    assert!(err.contains("Usage:"), "stderr: {err}");
}

#[test]
fn bogus_subcommand_prints_unknown_command_error() {
    let output = run(&["bogus"]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(
        err.contains("unknown or invalid command: bogus"),
        "stderr: {err}"
    );
}

#[test]
fn verify_with_bad_hex_signature_fails() {
    // `zz` is even-length but not valid hex, so decode_hex hits the
    // "invalid hex character" branch deterministically.
    let output = run(&["verify", "hello", "zz"]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("invalid hex character: z"), "stderr: {err}");
}

#[test]
fn pbkdf2_with_non_numeric_iter_fails() {
    // Salt-hex and out-len are valid; only the iter argument is non-numeric,
    // so the parse-error branch fires first.
    let output = run(&["pbkdf2", "password", "73616c74", "abc", "32"]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(
        err.contains("iterations must be a positive 32-bit integer"),
        "stderr: {err}"
    );
}

#[test]
fn sm4_decrypt_rejects_tampered_ciphertext() {
    let encrypted = run(&["sm4-encrypt", "bulk data"]);
    assert!(encrypted.status.success(), "stderr: {}", stderr(&encrypted));
    let ct_hex = stdout(&encrypted);
    let ct_hex = ct_hex.trim();
    assert!(ct_hex.len() >= 2 && ct_hex.len().is_multiple_of(2));

    // Flip the low nibble of the final ciphertext byte. The last block is
    // the PKCS#7 padding block, so this deterministically corrupts the pad
    // without changing the hex length or introducing non-hex characters.
    let mut tampered: Vec<u8> = ct_hex.as_bytes().to_vec();
    let last = tampered.len() - 1;
    let nibble = u8::from_str_radix(
        std::str::from_utf8(&tampered[last..]).expect("utf8 nibble"),
        16,
    )
    .expect("hex nibble");
    let flipped = nibble ^ 0x1;
    let flipped_hex = format!("{flipped:x}");
    tampered[last] = flipped_hex.as_bytes()[0];
    let tampered_hex = String::from_utf8(tampered).expect("utf8 tampered");
    assert_ne!(tampered_hex, ct_hex);

    let decrypted = run(&["sm4-decrypt", &tampered_hex]);
    assert!(!decrypted.status.success());
    let err = stderr(&decrypted);
    assert!(err.contains("SM4-CBC decryption failed"), "stderr: {err}");
}

// ---------------------------------------------------------------------------
// SM2 wire-format KAT (Known-Answer Test) suite
// ---------------------------------------------------------------------------
// Vectors live at the top of this file; rationale + regeneration steps are
// documented there. Each test feeds a pinned byte string into the
// deterministic side of an SM2 primitive (verify or decrypt) under the
// sample keypair and asserts the SDK still accepts / recovers it.

#[test]
fn sm2_verify_accepts_pinned_kat_signature_default_id() {
    let output = run(&["verify", KAT_MESSAGE, KAT_SIG_DEFAULT]);
    assert!(
        output.status.success(),
        "pinned KAT signature must verify -- if this fails, upstream wire \
         format or Z-value computation changed. stderr: {}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "valid\n");
}

#[test]
fn sm2_verify_accepts_pinned_kat_signature_custom_id() {
    let output = run(&[
        "verify",
        KAT_MESSAGE,
        KAT_SIG_ALICE,
        "--id",
        KAT_SIGNER_ID_ALICE,
    ]);
    assert!(
        output.status.success(),
        "pinned KAT signature with custom signer-id must verify -- if this \
         fails, the Z-value computation drifted on non-default IDs. \
         stderr: {}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "valid\n");
}

#[test]
fn sm2_decrypt_recovers_pinned_kat_ciphertext() {
    let output = run(&["decrypt", KAT_CIPHERTEXT]);
    assert!(
        output.status.success(),
        "pinned KAT ciphertext must decrypt -- if this fails, the SM2 \
         ASN.1 schema, the KDF, or the C1||C3||C2 framing changed. \
         stderr: {}",
        stderr(&output)
    );
    assert_eq!(
        stdout(&output),
        format!("{KAT_MESSAGE}\n"),
        "decrypted plaintext does not match the pinned message"
    );
}
