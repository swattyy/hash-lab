import hashlib
import re
import sys

import pytest
from rich.console import Console

import main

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


def test_cli_hash_mode_prints_full_digest_on_narrow_terminal(monkeypatch, capsys, console):
    console(width=60)
    digest = hashlib.sha512(b"hello world").hexdigest()
    out = run_cli(monkeypatch, capsys, "hello world", "--hash", "-a", "sha512")
    assert "…" not in out
    assert digest in re.sub(r"[│\s]", "", out)


def test_show_hash_info_prints_full_input_on_narrow_terminal(capsys, console):
    console(width=60)
    digest = hashlib.sha512(b"x").hexdigest()
    assert main.show_hash_info(digest) == ["SHA512"]
    assert digest in re.sub(r"[│\s]", "", capsys.readouterr().out)
