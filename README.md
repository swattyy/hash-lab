# hash-lab

[![CI](https://github.com/swattyy/hash-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/swattyy/hash-lab/actions/workflows/ci.yml)

An educational hash analysis and dictionary attack tool built for CTF challenges and security labs. Identify hash types, generate hashes, and run dictionary attacks with common password mutations.

## Features

- **Hash identification** -- automatically detect MD5, SHA1, SHA256, SHA512, NTLM, and bcrypt by length and format
- **Dictionary attacks** -- crack hashes using a wordlist with intelligent mutations
- **Password mutations** -- appended numbers (0-99), capitalization, leet speak (`a->@, e->3, s->$, o->0`), common suffixes
- **Hash generation** -- hash any plaintext with your choice of algorithm (NTLM falls back to a built-in pure-Python MD4 on OpenSSL 3 builds that no longer provide it)
- **Progress reporting** -- live attempt counter and timing stats

## Supported Hash Types

| Algorithm | Example Length | Detected |
|-----------|--------------|----------|
| MD5       | 32 chars     | Yes      |
| SHA1      | 40 chars     | Yes      |
| SHA256    | 64 chars     | Yes      |
| SHA512    | 128 chars    | Yes      |
| NTLM      | 32 chars     | Yes      |
| bcrypt    | 60 chars     | Yes      |

## Installation

```bash
git clone https://github.com/swattyy/hash-lab.git
cd hash-lab
pip install -r requirements.txt
```

Requires Python 3.11+.

## Usage

### Identify a hash

```bash
python main.py 5f4dcc3b5aa765d61d8327deb882cf99
```

Output:
```
hash-lab v1.0

                    Hash Analysis
┌────────────────┬──────────────────────────────────┐
│ Property       │ Value                            │
├────────────────┼──────────────────────────────────┤
│ Input          │ 5f4dcc3b5aa765d61d8327deb882cf99 │
│ Length         │ 32                               │
│ Possible types │ MD5, NTLM                        │
└────────────────┴──────────────────────────────────┘

Tip: Use --wordlist to attempt a dictionary attack.
```

### Crack a hash with a wordlist

```bash
python main.py 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist wordlists/common.txt -a md5
```

Output (timing varies):
```
hash-lab v1.0

                    Hash Analysis
┌────────────────┬──────────────────────────────────┐
│ Property       │ Value                            │
├────────────────┼──────────────────────────────────┤
│ Input          │ 5f4dcc3b5aa765d61d8327deb882cf99 │
│ Length         │ 32                               │
│ Possible types │ MD5, NTLM                        │
└────────────────┴──────────────────────────────────┘

Target hash:  5f4dcc3b5aa765d61d8327deb882cf99
Algorithm:    MD5
Wordlist:     wordlists/common.txt (54 words)
Mutations:    enabled (numbers, capitalize, leet, suffixes)


CRACKED!
                     Result
┌───────────┬──────────────────────────────────┐
│ Plaintext │ password                         │
│ Hash      │ 5f4dcc3b5aa765d61d8327deb882cf99 │
│ Algorithm │ MD5                              │
│ Attempts  │ 1                                │
│ Time      │ 0.00s                            │
└───────────┴──────────────────────────────────┘
```

### Hash a plaintext string

```bash
python main.py "hello world" --hash -a sha256
```

Output:
```
hash-lab v1.0

                                 Hashing Result
┌───────────┬──────────────────────────────────────────────────────────────────┐
│ Plaintext │ hello world                                                      │
│ Algorithm │ SHA256                                                           │
│ Hash      │ b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9 │
└───────────┴──────────────────────────────────────────────────────────────────┘
```

### Specify an algorithm for cracking

```bash
python main.py <hash> --wordlist wordlists/common.txt --algorithm sha256
```

## Project Structure

```
hash-lab/
  .github/workflows/ci.yml   # CI: ruff + pytest on Python 3.11-3.13
  main.py                    # CLI tool
  tests/
    conftest.py              # puts the repo root on sys.path
    test_hash_lab.py         # pytest suite
  wordlists/
    common.txt               # Sample wordlist (54 common passwords)
  LICENSE                    # MIT
  README.md
  requirements.txt           # Python dependencies
  ruff.toml                  # ruff lint settings
```

## Running tests

```bash
pip install -r requirements.txt pytest ruff
ruff check .
pytest
```

## Disclaimer

**For CTF challenges and authorized security testing only.** This tool is built for educational purposes as a learning aid for understanding how hash functions and dictionary attacks work. Do not use it against systems or data you do not own or have explicit authorization to test.
