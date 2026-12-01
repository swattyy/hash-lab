import hashlib
import re
import sys
from pathlib import Path

import pytest
from rich.console import Console

import main

ROOT = Path(__file__).resolve().parent.parent
WORDLIST = ROOT / "wordlists" / "common.txt"

# RFC 1320, appendix A.5 test suite.
RFC1320_VECTORS = [
    (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
    (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
    (b"message digest", "d9130a8164549fe818874806e1c7014b"),
    (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"),
    (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
]


@pytest.fixture
def console(monkeypatch):
    """Swap in a console with a fixed width so output checks don't depend on the terminal."""
    def use(width=200):
        monkeypatch.setattr(main, "console", Console(width=width, color_system=None))
    use()
    return use


@pytest.fixture
def no_md4(monkeypatch):
    """Make hashlib behave like an OpenSSL 3 build without the legacy provider."""
    real_new = hashlib.new

    def fake_new(name, *args, **kwargs):
        if name.lower() == "md4":
            raise ValueError("unsupported hash type md4")
        return real_new(name, *args, **kwargs)

    monkeypatch.setattr(hashlib, "new", fake_new)


def run_cli(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, "argv", ["main.py", *args])
    main.main()
    return capsys.readouterr().out


def test_identify_md5_is_ambiguous_with_ntlm():
    h = hashlib.md5(b"password").hexdigest()
    assert main.identify_hash(h) == ["MD5", "NTLM"]


@pytest.mark.parametrize("algo,expected", [("sha1", "SHA1"), ("sha256", "SHA256"), ("sha512", "SHA512")])
def test_identify_by_length(algo, expected):
    assert main.identify_hash(hashlib.new(algo, b"x").hexdigest()) == [expected]


def test_identify_bcrypt():
    h = "$2b$12$" + "a" * 53
    assert main.identify_hash(h) == ["bcrypt"]


@pytest.mark.parametrize("value", ["", "zzzz", "g" * 32, "abc123", "a" * 33])
def test_identify_unknown(value):
    assert main.identify_hash(value) == []


def test_identify_accepts_uppercase_hex():
    assert "MD5" in main.identify_hash(hashlib.md5(b"a").hexdigest().upper())


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256", "sha512", "MD5"])
def test_hash_string_matches_hashlib(algo):
    assert main.hash_string("hello", algo) == hashlib.new(algo.lower(), b"hello").hexdigest()


def test_hash_string_ntlm_known_vector():
    assert main.hash_string("password", "ntlm") == "8846f7eaee8fb117ad06bdd830b7586c"


@pytest.mark.parametrize("data,digest", RFC1320_VECTORS)
def test_md4_fallback_rfc1320_vectors(data, digest):
    assert main._md4_hexdigest(data) == digest


@pytest.mark.parametrize("password,digest", [
    ("password", "8846f7eaee8fb117ad06bdd830b7586c"),
    # 28 characters = 56 bytes of UTF-16LE, so MD4 needs two blocks.
    ("correct horse battery staple", "1b9d5effd34ac283c8efe2eacaea8bbc"),
])
def test_ntlm_without_openssl_md4_uses_fallback(no_md4, password, digest):
    with pytest.raises(ValueError):
        hashlib.new("md4")
    assert main.hash_string(password, "NTLM") == digest


def test_hash_string_unsupported_and_bcrypt_exit():
    with pytest.raises(SystemExit):
        main.hash_string("x", "whirlpool")
    with pytest.raises(SystemExit):
        main.hash_string("x", "bcrypt")


def test_generate_mutations_contents():
    muts = main.generate_mutations("password")
    expected = {"password", "Password", "PASSWORD", "password7", "Password99", "p@$$w0rd", "password!", "Password123"}
    assert expected <= set(muts)
    # 3 base + 200 numbered + 1 leet + 12 suffixes
    assert len(muts) == 216


def test_generate_mutations_no_leet_duplicate_when_unchanged():
    muts = main.generate_mutations("xyz")
    assert len(muts) == 215


def test_wordlist_sample_loads(monkeypatch, capsys, console):
    words = [w for w in WORDLIST.read_text(encoding="utf-8").splitlines() if w.strip()]
    monkeypatch.chdir(ROOT)
    target = hashlib.md5(b"password").hexdigest().upper()
    out = run_cli(monkeypatch, capsys, target, "--wordlist", "wordlists/common.txt")
    assert f"wordlists/common.txt ({len(words)} words)" in out
    assert "CRACKED" in out
    assert re.search(r"Plaintext\s+│ password\s", out)


def test_cli_cracks_sha1_without_algorithm_flag(monkeypatch, capsys, console):
    target = hashlib.sha1(b"Letmein7").hexdigest()
    out = run_cli(monkeypatch, capsys, target, "--wordlist", str(WORDLIST))
    assert "Algorithm:    SHA1" in out
    assert re.search(r"Plaintext\s+│ Letmein7\s", out)


def test_cli_ntlm_crack(monkeypatch, capsys, console):
    target = main.hash_string("dragon!", "ntlm")
    out = run_cli(monkeypatch, capsys, target, "--wordlist", str(WORDLIST), "-a", "ntlm")
    assert re.search(r"Plaintext\s+│ dragon!\s", out)


def test_cli_unknown_hash_with_wordlist_exits(monkeypatch, capsys, console):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, capsys, "not-a-hash", "--wordlist", str(WORDLIST))
    assert exc.value.code == 1
    assert "Cannot determine hash type" in capsys.readouterr().out


def test_cli_hash_mode_prints_full_digest_on_narrow_terminal(monkeypatch, capsys, console):
    console(width=60)
    digest = hashlib.sha512(b"hello world").hexdigest()
    out = run_cli(monkeypatch, capsys, "hello world", "--hash", "-a", "sha512")
    assert "…" not in out
    assert digest in re.sub(r"[│\s]", "", out)


def test_crack_hash_finds_mutated_password(capsys, console):
    target = hashlib.md5(b"Monkey42").hexdigest()
    main.crack_hash(target, str(WORDLIST), "MD5")
    out = capsys.readouterr().out
    assert "CRACKED" in out
    assert "Monkey42" in out


def test_crack_hash_not_found(tmp_path, capsys, console):
    wl = tmp_path / "wl.txt"
    wl.write_text("alpha\nbeta\n", encoding="utf-8")
    main.crack_hash(hashlib.md5(b"zzz-not-here").hexdigest(), str(wl), "MD5")
    out = capsys.readouterr().out
    assert "NOT FOUND" in out
    attempts = sum(len(main.generate_mutations(w)) for w in ("alpha", "beta"))
    assert f"after {attempts:,} attempts" in out


def test_crack_hash_strips_padding_and_skips_blank_lines(tmp_path, monkeypatch, capsys, console):
    monkeypatch.chdir(tmp_path)
    Path("wl.txt").write_text("  alpha  \n\n\nbeta\n", encoding="utf-8")
    main.crack_hash(hashlib.md5(b"Alpha42").hexdigest(), "wl.txt", "MD5")
    out = capsys.readouterr().out
    assert "wl.txt (2 words)" in out
    assert "CRACKED" in out


def test_crack_hash_missing_wordlist_exits(tmp_path):
    with pytest.raises(SystemExit):
        main.crack_hash("0" * 32, str(tmp_path / "missing.txt"), "MD5")


def test_show_hash_info_returns_possible_types(capsys, console):
    assert main.show_hash_info("a" * 40) == ["SHA1"]
    assert "SHA1" in capsys.readouterr().out


def test_show_hash_info_prints_full_input_on_narrow_terminal(capsys, console):
    console(width=60)
    digest = hashlib.sha512(b"x").hexdigest()
    assert main.show_hash_info(digest) == ["SHA512"]
    assert digest in re.sub(r"[│\s]", "", capsys.readouterr().out)
