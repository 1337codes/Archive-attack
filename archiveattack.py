#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         ArchiveAttack v7.0  —  Universal Archive Password Cracker            ║
║                                                                              ║
║  Formats : ZIP (ZipCrypto + AES-256), RAR v4/v5, 7-Zip,                     ║
║            ACE, ARJ, Microsoft Cabinet, LZH/LHA                             ║
║                                                                              ║
║  Default scan (no flags needed):                                             ║
║    Phase 1 — rockyou.txt          (plain wordlist)                           ║
║    Phase 2 — rockyou.txt          (+ best66 hashcat rules)                   ║
║    Phase 3 — seclists broad list  (openwall / darkc0de)                      ║
║                                                                              ║
║  All phases: multi-threaded, live progress, auto-extract on success          ║
╚══════════════════════════════════════════════════════════════════════════════╝

Quick-start
───────────
  python3 archiveattack.py -f backup.rar          # full 3-phase default scan
  python3 archiveattack.py -f vault.7z -w wl.txt  # single custom wordlist
  python3 archiveattack.py -f lock.zip -w wl.txt -r best64.rule -t 8
  python3 archiveattack.py -f lock.zip --brute --charset digits --min 4 --max 8
  python3 archiveattack.py -f backup.rar -P KnownPassword  # sanity-check mode
  python3 archiveattack.py --deps                 # show dependency table

Install all dependencies
────────────────────────
  pip install pyzipper rarfile py7zr
  sudo apt install unrar 7zip arj cabextract lhasa
"""

import argparse
import atexit
import contextlib
import itertools
import os
import queue
import shutil
import string
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple, Type

if sys.version_info < (3, 8):
    sys.exit("[!] Python 3.8+ required.")


# ── Optional Python dependency probes ────────────────────────────────────────

def _try_import(name: str):
    try:
        return __import__(name)
    except ImportError:
        return None

_pyzipper = _try_import("pyzipper")
_rarfile  = _try_import("rarfile")
_py7zr    = _try_import("py7zr")


# ══════════════════════════════════════════════════════════════════════════════
# § 1  SUBPROCESS HELPER  (shared by all binary-backed crackers)
# ══════════════════════════════════════════════════════════════════════════════

def _run_cmd(
    cmd: List[str],
    timeout: int = 15,
    stdin_data: Optional[bytes] = None,
) -> Tuple[int, str, str]:
    """
    Run *cmd* and return (returncode, stdout, stderr).
    Never raises; returns negative returncode on OS-level errors.
    """
    try:
        r = subprocess.run(
            cmd,
            input=stdin_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env={**os.environ, "LANG": "C", "LC_ALL": "C"},
        )
        return (
            r.returncode,
            r.stdout.decode("utf-8", errors="replace"),
            r.stderr.decode("utf-8", errors="replace"),
        )
    except subprocess.TimeoutExpired:
        return -1, "", "process timed out"
    except FileNotFoundError as exc:
        return -2, "", f"binary not found: {exc}"
    except Exception as exc:
        return -3, "", str(exc)


# ══════════════════════════════════════════════════════════════════════════════
# § 2  CASCADE CONFIGURATION
#      Edit DEFAULT_CASCADE to add / reorder phases.
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class CascadePhase:
    """One phase of the default cascade attack."""
    name:     str
    wordlist: List[str]                           # first existing path wins
    rule:     List[str] = field(default_factory=list)  # first existing path wins
    threads:  int = 4


# Candidate paths searched in order; first that exists on disk is used.

_ROCKYOU_PATHS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou-75.txt",
    "./rockyou.txt",
    str(Path.home() / "rockyou.txt"),
]

# NOTE: these must be hashcat-format .rule files, NOT wordlists.
_BEST66_PATHS = [
    "/usr/share/hashcat/rules/best66.rule",
    "/usr/share/hashcat/rules/best64.rule",
    "/usr/share/john/rules/best66.rule",
    "/usr/share/john/rules/best64.rule",
]

_BROAD_PATHS = [
    "/usr/share/seclists/Passwords/openwall.net-all.txt",
    "/usr/share/seclists/Passwords/darkc0de.txt",
    "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou-75.txt",
    "/usr/share/seclists/Passwords/Cracked-Hashes/milw0rm-dictionary.txt",
]

DEFAULT_CASCADE: List[CascadePhase] = [
    CascadePhase(
        name     = "Phase 1 — rockyou.txt (plain)",
        wordlist = _ROCKYOU_PATHS,
        rule     = [],
    ),
    CascadePhase(
        name     = "Phase 2 — rockyou.txt + best66 rules",
        wordlist = _ROCKYOU_PATHS,
        rule     = _BEST66_PATHS,
    ),
    CascadePhase(
        name     = "Phase 3 — openwall / seclists broad list",
        wordlist = _BROAD_PATHS,
        rule     = [],
    ),
]


def resolve_path(candidates: List[str]) -> Optional[str]:
    """Return the first existing file path from *candidates*, or None."""
    for p in candidates:
        if p and Path(p).is_file():
            return p
    return None


# ══════════════════════════════════════════════════════════════════════════════
# § 3  MAGIC-BYTE FORMAT DETECTION
# ══════════════════════════════════════════════════════════════════════════════

# (offset, magic_bytes, format_id, human_description)
_MAGIC_TABLE: List[Tuple[int, bytes, str, str]] = [
    (0,   b"Rar!\x1a\x07\x01\x00", "rar", "RAR archive v5"),
    (0,   b"Rar!\x1a\x07\x00",     "rar", "RAR archive v4"),
    (0,   b"Rar!\x1a\x07",         "rar", "RAR archive"),
    (0,   b"PK\x03\x04",           "zip", "ZIP archive"),
    (0,   b"7z\xbc\xaf\x27\x1c",  "7z",  "7-Zip archive"),
    (7,   b"**ACE**",              "ace", "ACE archive"),
    (0,   b"\x60\xea",            "arj", "ARJ archive"),
    (0,   b"MSCF",                "cab", "Microsoft Cabinet"),
    (2,   b"-lh0-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lh1-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lh4-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lh5-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lh6-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lh7-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lzs-",               "lzh", "LZH/LHA archive"),
    (2,   b"-lz4-",               "lzh", "LZH/LHA archive"),
    (0,   b"\x1f\x8b",           "gz",  "GZIP (no password support)"),
    (0,   b"BZh",                "bz2", "BZIP2 (no password support)"),
    (0,   b"\xfd7zXZ\x00",      "xz",  "XZ (no password support)"),
    (257, b"ustar",              "tar", "TAR (no password support)"),
]

_EXT_MAP: Dict[str, str] = {
    ".zip":"zip", ".jar":"zip", ".apk":"zip", ".epub":"zip",
    ".war":"zip", ".ear":"zip", ".aar":"zip",
    ".docx":"zip", ".xlsx":"zip", ".pptx":"zip",
    ".odt":"zip",  ".ods":"zip",  ".odp":"zip",
    ".rar":"rar",
    ".7z":"7z",
    ".ace":"ace",
    ".arj":"arj",
    ".cab":"cab",
    ".lzh":"lzh", ".lha":"lzh",
    ".gz":"gz",   ".tgz":"gz",
    ".bz2":"bz2", ".tbz":"bz2", ".tbz2":"bz2",
    ".xz":"xz",   ".txz":"xz",
    ".tar":"tar",
}

_NO_PASSWORD_FORMATS = {"gz", "bz2", "xz", "tar"}


def detect_format(path: str) -> Tuple[Optional[str], str]:
    """
    Identify archive format by magic bytes, falling back to file extension.
    Returns (format_id, description) or (None, error_reason).
    """
    try:
        with open(path, "rb") as fh:
            header = fh.read(264)
    except OSError as exc:
        return None, f"Cannot read file: {exc}"

    for offset, magic, fmt, desc in _MAGIC_TABLE:
        end = offset + len(magic)
        if len(header) >= end and header[offset:end] == magic:
            return fmt, desc

    ext = Path(path).suffix.lower()
    if ext in _EXT_MAP:
        fmt = _EXT_MAP[ext]
        return fmt, f"{fmt.upper()} archive (identified by extension)"

    return None, "Unknown / unsupported format"


# ══════════════════════════════════════════════════════════════════════════════
# § 4  HASHCAT-COMPATIBLE RULE ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class RuleEngine:
    """
    Implements a subset of hashcat word-mangling rules.

    Supported commands
    ──────────────────
    :  pass-through     l  lowercase      u  uppercase      c  capitalise
    C  inv-capitalise   t  swapcase all   T  toggle pos N   r  reverse
    d  duplicate        f  reflect        q  double chars   {  rotate left
    }  rotate right     [  del first      ]  del last       $  append char
    ^  prepend char     D  del at pos N   x  extract N..M   O  omit N..M
    i  insert at N      o  overwrite N    s  replace X→Y    @  purge char
    z  dup first N      Z  dup last N     p  repeat N times '  truncate to N
    S  leet-speak       3  alias for S
    """

    _LEET = str.maketrans("aAeEiIoOsS", "4433110055")

    @classmethod
    def apply_rule_line(cls, word: str, rule_line: str) -> List[str]:
        rule_line = rule_line.strip()
        if not rule_line or rule_line.startswith("#"):
            return [word]
        results = [word]
        for token in rule_line.split():
            expanded: List[str] = []
            for w in results:
                expanded.extend(cls._apply_token(w, token))
            if expanded:
                results = expanded
        return results

    @classmethod
    def _apply_token(cls, word: str, token: str) -> List[str]:
        if not token:
            return [word]
        cmd = token[0]
        arg = token[1:]

        def hi(idx: int = 0) -> int:
            """Parse arg[idx] as a hex digit."""
            return int(arg[idx], 16) if len(arg) > idx else 0

        try:
            if   cmd == ":": return [word]
            elif cmd == "l": return [word.lower()]
            elif cmd == "u": return [word.upper()]
            elif cmd == "c": return [word.capitalize()]
            elif cmd == "C": return [word[0].lower() + word[1:].upper()] if word else [word]
            elif cmd == "t": return [word.swapcase()]
            elif cmd == "T":
                p = hi()
                if 0 <= p < len(word):
                    lst = list(word); lst[p] = lst[p].swapcase()
                    return ["".join(lst)]
            elif cmd == "r": return [word[::-1]]
            elif cmd == "d": return [word * 2]
            elif cmd == "f": return [word + word[::-1]]
            elif cmd == "q": return ["".join(c * 2 for c in word)]
            elif cmd == "{": return [word[1:] + word[:1]]
            elif cmd == "}": return [word[-1:] + word[:-1]]
            elif cmd == "[": return [word[1:]]
            elif cmd == "]": return [word[:-1]]
            elif cmd == "$":
                if arg: return [word + arg[0]]
            elif cmd == "^":
                if arg: return [arg[0] + word]
            elif cmd == "D":
                p = hi()
                if 0 <= p < len(word):
                    return [word[:p] + word[p+1:]]
            elif cmd == "x":
                if len(arg) >= 2:
                    start, ln = hi(0), hi(1)
                    return [word[start:start+ln]]
            elif cmd == "O":
                if len(arg) >= 2:
                    start, ln = hi(0), hi(1)
                    return [word[:start] + word[start+ln:]]
            elif cmd == "i":
                if len(arg) >= 2:
                    p, ch = hi(0), arg[1]
                    if 0 <= p <= len(word):
                        return [word[:p] + ch + word[p:]]
            elif cmd == "o":
                if len(arg) >= 2:
                    p, ch = hi(0), arg[1]
                    if 0 <= p < len(word):
                        return [word[:p] + ch + word[p+1:]]
            elif cmd == "s":
                if len(arg) >= 2:
                    return [word.replace(arg[0], arg[1])]
            elif cmd == "@":
                if arg: return [word.replace(arg[0], "")]
            elif cmd == "z":
                n = hi() or 1
                return [word[:n] * n + word[n:]]
            elif cmd == "Z":
                n = hi() or 1
                if len(word) >= n:
                    return [word[:-n] + word[-n:] * n]
            elif cmd == "p":
                n = hi() or 1
                return [word * n]
            elif cmd == "'":
                return [word[:hi()]]
            elif cmd in ("S", "3"):
                return [word.translate(cls._LEET)]
        except (ValueError, IndexError, TypeError):
            pass

        return [word]   # unknown / malformed rule → pass-through


def load_rules(rule_file: str) -> List[str]:
    """Load non-empty, non-comment lines from a hashcat rule file."""
    rules: List[str] = []
    try:
        with open(rule_file, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    rules.append(s)
    except OSError as exc:
        sys.exit(f"[!] Cannot open rule file: {exc}")
    return rules


# ══════════════════════════════════════════════════════════════════════════════
# § 5  PASSWORD GENERATORS
# ══════════════════════════════════════════════════════════════════════════════

def wordlist_generator(wordlist_path: str, rules: List[str]) -> Iterator[str]:
    """
    Yield unique candidate passwords from a wordlist file, optionally
    expanded by hashcat rule lines.

    Per-base-word deduplication ensures each variant is yielded exactly
    once per source word. The deduplication set is intentionally reset for
    each new base word so that the same string can appear as a variant of
    a different base word.
    """
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as fh:
        for raw_line in fh:
            base = raw_line.rstrip("\r\n")
            if not base:
                continue

            seen: set = {base}
            yield base

            for rule_line in rules:
                for variant in RuleEngine.apply_rule_line(base, rule_line):
                    if variant and variant not in seen:
                        seen.add(variant)
                        yield variant


def bruteforce_generator(charset: str, min_len: int, max_len: int) -> Iterator[str]:
    """Yield every combination of charset characters for lengths min_len..max_len."""
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


# ══════════════════════════════════════════════════════════════════════════════
# § 6  THREAD-SAFE PROGRESS TRACKER
# ══════════════════════════════════════════════════════════════════════════════

class Progress:
    """Atomic counter + rate display, safe for use from many threads."""

    _INTERVAL = 0.4   # minimum seconds between screen updates

    def __init__(self, phase_name: str = ""):
        self._lock       = threading.Lock()
        self._attempts   = 0
        self._start      = time.monotonic()
        self._last_print = 0.0
        self._last_word  = ""
        self.phase_name  = phase_name

    def tick(self, word: str) -> None:
        with self._lock:
            self._attempts += 1
            self._last_word = word

    def render(self, force: bool = False) -> None:
        with self._lock:
            now = time.monotonic()
            if not force and (now - self._last_print) < self._INTERVAL:
                return
            elapsed  = now - self._start
            rate     = self._attempts / elapsed if elapsed > 0 else 0
            attempts = self._attempts
            word     = self._last_word
            self._last_print = now

        short = (word[:52] + "…") if len(word) > 53 else word
        print(
            f"\r  {attempts:>11,}  tried  │  {rate:>9,.0f}/s  │  {short:<53}",
            end="", flush=True,
        )

    def phase_summary(self) -> str:
        with self._lock:
            elapsed  = time.monotonic() - self._start
            attempts = self._attempts
        rate = attempts / elapsed if elapsed > 0 else 0
        return (
            f"Tried {attempts:,} passwords in {elapsed:.1f}s "
            f"({rate:,.0f}/s) — not found"
        )

    def final_summary(self, found: bool, password: Optional[str] = None) -> None:
        with self._lock:
            elapsed  = time.monotonic() - self._start
            attempts = self._attempts
        rate = attempts / elapsed if elapsed > 0 else 0
        bar = "═" * 68
        print(f"\n\n{bar}")
        if found:
            print(f"  ✔  PASSWORD FOUND  →  {password}")
        else:
            print(f"  ✘  Password not found")
        print(bar)
        print(f"  Attempts : {attempts:,}")
        print(f"  Elapsed  : {elapsed:.2f}s  ({elapsed / 60:.2f} min)")
        print(f"  Rate     : {rate:,.0f} passwords / second")
        print(bar)

    @property
    def attempts(self) -> int:
        with self._lock:
            return self._attempts

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self._start


# ══════════════════════════════════════════════════════════════════════════════
# § 7  ABSTRACT CRACKER BASE
# ══════════════════════════════════════════════════════════════════════════════

class ArchiveCracker(ABC):
    """
    Contract every format-specific cracker must satisfy.

    test_password() MUST be thread-safe — open fresh handles each call,
    never share file descriptors across threads.
    """

    FORMAT_ID:   str       = ""
    DESCRIPTION: str       = ""
    PIP_DEPS:    List[str] = []
    BIN_DEPS:    List[str] = []

    def __init__(self, archive_path: str) -> None:
        self.archive_path = str(Path(archive_path).resolve())
        self._check_deps()
        self._validate()

    def _check_deps(self) -> None:
        missing_pip, missing_bin = [], []
        for pkg in self.PIP_DEPS:
            if _try_import(pkg.replace("-", "_").split("[")[0]) is None:
                missing_pip.append(pkg)
        for binary in self.BIN_DEPS:
            if shutil.which(binary) is None:
                missing_bin.append(binary)
        if missing_pip or missing_bin:
            lines = [f"\n[!] Missing requirements to crack {self.FORMAT_ID.upper()}:"]
            if missing_pip:
                lines.append(f"    pip install {' '.join(missing_pip)}")
            if missing_bin:
                lines.append(f"    sudo apt install {' '.join(missing_bin)}")
            sys.exit("\n".join(lines))

    def _validate(self) -> None:
        """Post-dep-check hook — subclasses may sys.exit() here."""

    @abstractmethod
    def is_encrypted(self) -> bool:
        """Return True if the archive requires a password."""

    @abstractmethod
    def test_password(self, password: str) -> bool:
        """Return True iff *password* successfully unlocks the archive.
        Must be thread-safe."""

    def extract(self, password: str, output_dir: str) -> bool:
        """Extract to *output_dir*.  Return True on success."""
        return False


# ══════════════════════════════════════════════════════════════════════════════
# § 8  ZIP CRACKER  (ZipCrypto via stdlib + AES-256 via pyzipper)
# ══════════════════════════════════════════════════════════════════════════════

class ZipCracker(ArchiveCracker):
    FORMAT_ID   = "zip"
    DESCRIPTION = "ZIP archive"

    def __init__(self, archive_path: str) -> None:
        # Detect AES encryption before dep-check so PIP_DEPS is set correctly.
        self._is_aes = self._sniff_aes(archive_path)
        if self._is_aes:
            self.PIP_DEPS = ["pyzipper"]
        super().__init__(archive_path)
        self._test_member: Optional[str] = self._find_test_member()

    @staticmethod
    def _sniff_aes(path: str) -> bool:
        """Return True if any member uses AES encryption (extra-field 0x9901)."""
        try:
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.flag_bits & 0x1 and info.extra and b"\x01\x99" in info.extra:
                        return True
        except Exception:
            pass
        return False

    def _open(self):
        if self._is_aes:
            return _pyzipper.AESZipFile(self.archive_path)
        return zipfile.ZipFile(self.archive_path)

    def _find_test_member(self) -> Optional[str]:
        """Pick the smallest non-directory member for fast password tests."""
        try:
            with self._open() as zf:
                members = [i for i in zf.infolist() if not i.is_dir()]
                if not members:
                    return None
                # Smallest file = fastest read; fall back to any member.
                by_size = [m for m in members if m.file_size > 0]
                if by_size:
                    return min(by_size, key=lambda m: m.file_size).filename
                return members[0].filename
        except Exception:
            return None

    def is_encrypted(self) -> bool:
        try:
            with self._open() as zf:
                return any(i.flag_bits & 0x1 for i in zf.infolist())
        except Exception:
            return False

    def test_password(self, password: str) -> bool:
        if not self._test_member:
            return False
        try:
            with self._open() as zf:
                zf.read(self._test_member, pwd=password.encode("utf-8", errors="replace"))
            return True
        except Exception:
            return False

    def extract(self, password: str, output_dir: str) -> bool:
        try:
            with self._open() as zf:
                zf.extractall(
                    path=output_dir,
                    pwd=password.encode("utf-8", errors="replace"),
                )
            return True
        except Exception as exc:
            print(f"\n[!] Extraction error: {exc}")
            return False


# ══════════════════════════════════════════════════════════════════════════════
# § 9  RAR CRACKER
#      Uses the `unrar` binary directly for both testing and extraction.
#      The `rarfile` Python library is used only for is_encrypted() because
#      it silently swallows wrong-password errors on RAR v5 making it an
#      unreliable true/false oracle for test_password().
# ══════════════════════════════════════════════════════════════════════════════

class RarCracker(ArchiveCracker):
    FORMAT_ID   = "rar"
    DESCRIPTION = "RAR archive"
    PIP_DEPS    = ["rarfile"]
    BIN_DEPS    = ["unrar"]

    def _validate(self) -> None:
        import rarfile as rf
        try:
            with rf.RarFile(self.archive_path):
                pass   # just confirm it parses as a valid RAR
        except rf.NotRarFile:
            sys.exit(f"[!] '{self.archive_path}' is not a valid RAR archive.")

    def is_encrypted(self) -> bool:
        """
        Use `unrar t -p- -y` (empty password) to probe encryption.
        Exit 0  → archive opens without a password (not encrypted).
        Non-zero → password required (or corrupted, but test_password
                   will confirm either way).
        """
        rc, _out, _err = _run_cmd(
            ["unrar", "t", "-p-", "-y", self.archive_path]
        )
        return rc != 0

    def test_password(self, password: str) -> bool:
        """
        Shell to: unrar t -p<password> -y <archive>
          -p  password (no space between flag and value)
          -y  yes to all prompts (non-interactive)
        Exit 0 = correct password; anything else = wrong.
        """
        rc, _out, _err = _run_cmd(
            ["unrar", "t", f"-p{password}", "-y", self.archive_path]
        )
        return rc == 0

    def extract(self, password: str, output_dir: str) -> bool:
        os.makedirs(output_dir, exist_ok=True)
        rc, _out, err = _run_cmd(
            ["unrar", "x", f"-p{password}", "-y", "-o+",
             self.archive_path, output_dir + "/"],
            timeout=120,
        )
        if rc != 0:
            print(f"\n[!] unrar extraction failed (exit {rc}): {err.strip()}")
        return rc == 0


# ══════════════════════════════════════════════════════════════════════════════
# § 10  7-ZIP CRACKER
#       Prefers the `7z` / `7za` binary (most reliable, same approach as RAR).
#       Falls back to pure-Python `py7zr` if no binary is present.
# ══════════════════════════════════════════════════════════════════════════════

class SevenZipCracker(ArchiveCracker):
    FORMAT_ID   = "7z"
    DESCRIPTION = "7-Zip archive"

    def __init__(self, archive_path: str) -> None:
        # Resolve which backend to use before dep-check.
        self._binary: Optional[str] = (
            shutil.which("7z") or shutil.which("7za") or shutil.which("7zz")
        )
        if not self._binary:
            # No binary available — require py7zr.
            self.PIP_DEPS = ["py7zr"]
        super().__init__(archive_path)

    def _validate(self) -> None:
        if not self._binary:
            # Verify the archive is readable via py7zr.
            import py7zr
            try:
                with py7zr.SevenZipFile(self.archive_path, "r"):
                    pass
            except py7zr.exceptions.PasswordRequired:
                pass   # encrypted — expected
            except py7zr.exceptions.Bad7zFile:
                sys.exit(f"[!] '{self.archive_path}' is not a valid 7-Zip archive.")
            except Exception:
                pass

    def is_encrypted(self) -> bool:
        if self._binary:
            # `7z l -slt` outputs technical info; look for "Encrypted = +"
            # Header-encrypted archives show "Wrong password" on listing.
            rc, out, err = _run_cmd([self._binary, "l", "-slt", self.archive_path])
            combined = out + err
            return (
                "Encrypted = +" in combined
                or "Wrong password" in combined
                or "Can not open encrypted archive" in combined
            )
        import py7zr
        try:
            with py7zr.SevenZipFile(self.archive_path, "r") as sz:
                return sz.needs_password()
        except py7zr.exceptions.PasswordRequired:
            return True
        except Exception:
            return True

    def test_password(self, password: str) -> bool:
        if self._binary:
            # `7z t -p<pw> -y` tests the archive; exit 0 = correct password.
            rc, _out, _err = _run_cmd(
                [self._binary, "t", f"-p{password}", "-y", self.archive_path]
            )
            return rc == 0

        # ── py7zr fallback ──────────────────────────────────────────────────
        import py7zr
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                with py7zr.SevenZipFile(
                    self.archive_path, "r", password=password
                ) as sz:
                    # extractall() triggers CRC verification — wrong password
                    # raises Bad7zFile or CRCError.
                    sz.extractall(path=tmpdir)
            return True
        except Exception:
            return False

    def extract(self, password: str, output_dir: str) -> bool:
        os.makedirs(output_dir, exist_ok=True)
        if self._binary:
            rc, _out, err = _run_cmd(
                [self._binary, "x", f"-p{password}", "-y",
                 f"-o{output_dir}", self.archive_path],
                timeout=120,
            )
            if rc != 0:
                print(f"\n[!] 7z extraction failed (exit {rc}): {err.strip()}")
            return rc == 0

        import py7zr
        try:
            with py7zr.SevenZipFile(
                self.archive_path, "r", password=password
            ) as sz:
                sz.extractall(path=output_dir)
            return True
        except Exception as exc:
            print(f"\n[!] Extraction error: {exc}")
            return False


# ══════════════════════════════════════════════════════════════════════════════
# § 11  BINARY-BACKED CRACKER BASE
#       For formats that rely exclusively on external CLI tools.
# ══════════════════════════════════════════════════════════════════════════════

class BinaryCracker(ArchiveCracker):
    """
    Subclasses implement three methods:
      _build_test_cmd(password)            → List[str]
      _build_extract_cmd(password, outdir) → List[str]
      _is_success(rc, stdout, stderr)      → bool
    """

    @abstractmethod
    def _build_test_cmd(self, password: str) -> List[str]: ...

    @abstractmethod
    def _build_extract_cmd(self, password: str, output_dir: str) -> List[str]: ...

    @abstractmethod
    def _is_success(self, rc: int, stdout: str, stderr: str) -> bool: ...

    def test_password(self, password: str) -> bool:
        rc, out, err = _run_cmd(self._build_test_cmd(password))
        return self._is_success(rc, out, err)

    def extract(self, password: str, output_dir: str) -> bool:
        os.makedirs(output_dir, exist_ok=True)
        rc, _out, _err = _run_cmd(
            self._build_extract_cmd(password, output_dir), timeout=120
        )
        return rc == 0


# ══════════════════════════════════════════════════════════════════════════════
# § 12  ACE CRACKER  (unace binary)
# ══════════════════════════════════════════════════════════════════════════════

class AceCracker(BinaryCracker):
    """
    ACE archives via `unace`.
    Install: sudo apt install unace

    unace t -p<pw> <archive> → exit 0 = correct password
    """
    FORMAT_ID   = "ace"
    DESCRIPTION = "ACE archive"
    BIN_DEPS    = ["unace"]

    def is_encrypted(self) -> bool:
        rc, out, err = _run_cmd(["unace", "v", self.archive_path])
        combined = (out + err).lower()
        return "password" in combined or "encrypted" in combined

    def _build_test_cmd(self, p: str) -> List[str]:
        return ["unace", "t", f"-p{p}", self.archive_path]

    def _build_extract_cmd(self, p: str, d: str) -> List[str]:
        return ["unace", "x", f"-p{p}", self.archive_path, d + "/"]

    def _is_success(self, rc: int, out: str, err: str) -> bool:
        if rc != 0:
            return False
        combined = (out + err).lower()
        return "bad password" not in combined and "crc error" not in combined


# ══════════════════════════════════════════════════════════════════════════════
# § 13  ARJ CRACKER  (arj binary)
# ══════════════════════════════════════════════════════════════════════════════

class ArjCracker(BinaryCracker):
    """
    ARJ archives via `arj`.
    Install: sudo apt install arj

    arj t -g<pw> <archive> → exit 0 = correct password
    """
    FORMAT_ID   = "arj"
    DESCRIPTION = "ARJ archive"
    BIN_DEPS    = ["arj"]

    def is_encrypted(self) -> bool:
        rc, out, err = _run_cmd(["arj", "v", self.archive_path])
        combined = (out + err).lower()
        return "garbled" in combined or "password" in combined

    def _build_test_cmd(self, p: str) -> List[str]:
        return ["arj", "t", f"-g{p}", self.archive_path]

    def _build_extract_cmd(self, p: str, d: str) -> List[str]:
        return ["arj", "x", f"-g{p}", "-ow", self.archive_path, d + "/"]

    def _is_success(self, rc: int, out: str, err: str) -> bool:
        return rc == 0 and "garbled" not in (out + err).lower()


# ══════════════════════════════════════════════════════════════════════════════
# § 14  CAB CRACKER  (cabextract binary)
# ══════════════════════════════════════════════════════════════════════════════

class CabCracker(BinaryCracker):
    """
    Microsoft Cabinet archives via `cabextract`.
    Install: sudo apt install cabextract

    cabextract --test --password=<pw> <archive> → exit 0 = correct
    """
    FORMAT_ID   = "cab"
    DESCRIPTION = "Microsoft Cabinet"
    BIN_DEPS    = ["cabextract"]

    def is_encrypted(self) -> bool:
        rc, out, err = _run_cmd(["cabextract", "-l", self.archive_path])
        return "encrypted" in (out + err).lower()

    def _build_test_cmd(self, p: str) -> List[str]:
        return ["cabextract", "--test", f"--password={p}", self.archive_path]

    def _build_extract_cmd(self, p: str, d: str) -> List[str]:
        return ["cabextract", f"--password={p}", f"--directory={d}", self.archive_path]

    def _is_success(self, rc: int, out: str, err: str) -> bool:
        if rc != 0:
            return False
        combined = (out + err).lower()
        return "failed" not in combined and "wrong password" not in combined


# ══════════════════════════════════════════════════════════════════════════════
# § 15  LZH/LHA CRACKER  (lhasa preferred, lha as fallback)
# ══════════════════════════════════════════════════════════════════════════════

class LzhCracker(BinaryCracker):
    """
    LZH/LHA archives via `lhasa` (preferred) or `lha` (fallback).
    Install: sudo apt install lhasa

    Notes
    ─────
    • Password support in LHA is limited to -lh7- compression and newer.
    • lhasa does not support a test command with a password; we extract
      to a persistent temp directory and check the exit code.
    • The temp directory is created once and cleaned up via atexit.
    """
    FORMAT_ID   = "lzh"
    DESCRIPTION = "LZH/LHA archive"

    def __init__(self, archive_path: str) -> None:
        self._bin: str = "lhasa" if shutil.which("lhasa") else "lha"
        if not shutil.which(self._bin):
            self.BIN_DEPS = ["lhasa"]
        self._tmpdir: Optional[str] = None
        super().__init__(archive_path)

    def _validate(self) -> None:
        # Create a persistent temp dir for lhasa extraction tests.
        self._tmpdir = tempfile.mkdtemp(prefix="archiveattack_lzh_")
        atexit.register(shutil.rmtree, self._tmpdir, True)

    def is_encrypted(self) -> bool:
        rc, out, err = _run_cmd([self._bin, "v", self.archive_path])
        combined = (out + err).lower()
        return "password" in combined or "encrypted" in combined

    def _build_test_cmd(self, p: str) -> List[str]:
        if self._bin == "lha":
            return ["lha", f"tp{p}", self.archive_path]
        # lhasa: extract to tmpdir, check exit code.
        return ["lhasa", "--extract", f"--output-directory={self._tmpdir}",
                self.archive_path]

    def _build_extract_cmd(self, p: str, d: str) -> List[str]:
        if self._bin == "lha":
            return ["lha", f"xp{p}", self.archive_path]
        return ["lhasa", "--extract", f"--output-directory={d}", self.archive_path]

    def _is_success(self, rc: int, out: str, err: str) -> bool:
        if rc != 0:
            return False
        combined = (out + err).lower()
        return "error" not in combined and "bad password" not in combined


# ══════════════════════════════════════════════════════════════════════════════
# § 16  REGISTRY & FACTORY
# ══════════════════════════════════════════════════════════════════════════════

_REGISTRY: Dict[str, Type[ArchiveCracker]] = {
    "zip": ZipCracker,
    "rar": RarCracker,
    "7z":  SevenZipCracker,
    "ace": AceCracker,
    "arj": ArjCracker,
    "cab": CabCracker,
    "lzh": LzhCracker,
}


def build_cracker(archive_path: str) -> ArchiveCracker:
    """
    Auto-detect format and return the appropriate cracker.
    Calls sys.exit() with a helpful message on any error.
    """
    if not Path(archive_path).exists():
        sys.exit(f"[!] File not found: {archive_path}")

    fmt, desc = detect_format(archive_path)

    if fmt is None:
        sys.exit(
            f"[!] Cannot identify format of '{archive_path}'.\n"
            f"    Hint: run  file '{archive_path}'  to inspect it."
        )
    if fmt in _NO_PASSWORD_FORMATS:
        sys.exit(f"[!] {desc} — this format has no password protection.")
    if fmt not in _REGISTRY:
        sys.exit(
            f"[!] Format detected: {desc}\n"
            f"    No cracker implemented for '{fmt}' yet.\n"
            f"    Subclass BinaryCracker and add it to _REGISTRY."
        )

    print(f"[*] Detected  : {desc}")
    cracker = _REGISTRY[fmt](archive_path)

    if not cracker.is_encrypted():
        sys.exit(
            f"[!] '{archive_path}' is not password-protected — nothing to crack."
        )

    return cracker


# ══════════════════════════════════════════════════════════════════════════════
# § 17  MULTI-THREADED ATTACK ENGINE
# ══════════════════════════════════════════════════════════════════════════════

@contextlib.contextmanager
def _suppress():
    try:
        yield
    except Exception:
        pass


class AttackEngine:
    """
    Bounded-queue multi-threaded engine.

    Architecture
    ────────────
    • Main thread reads the generator and pushes passwords into a bounded
      queue (back-pressure prevents memory blow-up on huge wordlists).
    • N worker threads consume from the queue and call test_password().
    • The first worker to succeed atomically claims self._result via a
      threading.Lock, sets the stop event, and all workers drain cleanly.
    • KeyboardInterrupt is caught internally — run() returns None cleanly
      instead of propagating a traceback.
    """

    _QUEUE_MAXSIZE = 2048
    _JOIN_TIMEOUT  = 5.0

    def __init__(
        self,
        cracker:  ArchiveCracker,
        threads:  int  = 4,
        verbose:  bool = True,
        progress: Optional[Progress] = None,
    ) -> None:
        self.cracker  = cracker
        self.threads  = max(1, threads)
        self.verbose  = verbose
        self.progress = progress or Progress()

        self._queue:       queue.Queue            = queue.Queue(maxsize=self._QUEUE_MAXSIZE)
        self._stop:        threading.Event        = threading.Event()
        self._result:      Optional[str]          = None
        self._result_lock: threading.Lock         = threading.Lock()
        self._workers:     List[threading.Thread] = []
        self.interrupted:  bool                   = False

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                password: Optional[str] = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue

            if password is None:          # poison pill — exit gracefully
                self._queue.task_done()
                break

            self.progress.tick(password)
            if self.verbose:
                self.progress.render()

            if self.cracker.test_password(password):
                # Atomically claim the result — first writer wins.
                with self._result_lock:
                    if self._result is None:
                        self._result = password
                self._stop.set()

            self._queue.task_done()

    def run(self, generator: Iterator[str]) -> Optional[str]:
        """
        Drive the attack.  Returns the found password or None.
        Never raises KeyboardInterrupt — sets self.interrupted = True instead.
        """
        self._stop.clear()
        self._result = None
        self._workers = []

        for _ in range(self.threads):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()
            self._workers.append(t)

        try:
            for password in generator:
                if self._stop.is_set():
                    break
                while not self._stop.is_set():
                    try:
                        self._queue.put(password, timeout=0.25)
                        break
                    except queue.Full:
                        continue

        except KeyboardInterrupt:
            print(f"\n\n[!] Interrupted by user.")
            self.interrupted = True
            self._stop.set()

        # Send one poison pill per worker so they all exit.
        for _ in self._workers:
            with _suppress():
                self._queue.put(None, timeout=2)

        for worker in self._workers:
            worker.join(timeout=self._JOIN_TIMEOUT)

        if self.verbose:
            self.progress.render(force=True)

        return self._result

    @property
    def found(self) -> bool:
        return self._result is not None


# ══════════════════════════════════════════════════════════════════════════════
# § 18  CASCADE RUNNER
# ══════════════════════════════════════════════════════════════════════════════

def run_cascade(
    cracker: ArchiveCracker,
    phases:  List[CascadePhase],
    threads: int  = 4,
    verbose: bool = True,
) -> Optional[str]:
    """
    Run each CascadePhase in order, stopping immediately on success.
    Returns the found password, or None if all phases fail / user interrupts.
    """
    total_start = time.monotonic()
    total_tried = 0

    for idx, phase in enumerate(phases, 1):

        # ── Resolve wordlist ─────────────────────────────────────────────────
        wordlist = resolve_path(phase.wordlist)
        if not wordlist:
            print(f"\n[*] {phase.name}")
            print(f"    ⚠  Skipping — no wordlist found.  Candidates checked:")
            for p in phase.wordlist:
                mark = "✔" if Path(p).is_file() else "✘"
                print(f"       {mark}  {p}")
            continue

        # ── Resolve rule file (optional) ─────────────────────────────────────
        rule_path = resolve_path(phase.rule) if phase.rule else None
        rules: List[str] = load_rules(rule_path) if rule_path else []

        # ── Phase header ──────────────────────────────────────────────────────
        wl_mb = Path(wordlist).stat().st_size / 1_048_576
        bar   = "─" * 68
        print(f"\n{bar}")
        print(f"  [{idx}/{len(phases)}]  {phase.name}")
        print(f"  Wordlist : {wordlist}  ({wl_mb:.1f} MB)")
        if rule_path:
            print(f"  Rules    : {rule_path}  ({len(rules)} transformations)")
        print(f"  Threads  : {threads}")
        print(f"{bar}")
        print(f"  {'Attempts':>11}          Rate        Current candidate")
        print(f"  {'─'*11}  {'─'*14}  {'─'*53}")

        phase_progress = Progress(phase.name)
        engine = AttackEngine(
            cracker,
            threads  = threads,
            verbose  = verbose,
            progress = phase_progress,
        )

        result = engine.run(wordlist_generator(wordlist, rules))

        total_tried += phase_progress.attempts

        if engine.interrupted:
            _cascade_interrupt_summary(total_tried, total_start)
            return None

        if result:
            elapsed = time.monotonic() - total_start
            rate    = total_tried / elapsed if elapsed > 0 else 0
            bar2    = "═" * 68
            print(f"\n\n{bar2}")
            print(f"  ✔  PASSWORD FOUND  →  {result}")
            print(f"  Found in   : {phase.name}")
            print(f"{bar2}")
            print(f"  Total tried : {total_tried:,}")
            print(f"  Total time  : {elapsed:.2f}s ({elapsed / 60:.2f} min)")
            print(f"  Rate        : {rate:,.0f}/s")
            print(f"{bar2}")
            return result

        print(f"\n  {phase_progress.phase_summary()}")

    # All phases exhausted without success.
    elapsed = time.monotonic() - total_start
    rate    = total_tried / elapsed if elapsed > 0 else 0
    bar2    = "═" * 68
    print(f"\n\n{bar2}")
    print(f"  ✘  Password not found across all {len(phases)} phase(s)")
    print(f"{bar2}")
    print(f"  Total tried : {total_tried:,}")
    print(f"  Total time  : {elapsed:.2f}s ({elapsed / 60:.2f} min)")
    print(f"  Rate        : {rate:,.0f}/s")
    print(f"{bar2}")
    return None


def _cascade_interrupt_summary(total_tried: int, start: float) -> None:
    elapsed = time.monotonic() - start
    rate    = total_tried / elapsed if elapsed > 0 else 0
    bar     = "═" * 68
    print(f"\n{bar}")
    print(f"  ✘  Attack interrupted")
    print(f"{bar}")
    print(f"  Total tried : {total_tried:,}")
    print(f"  Total time  : {elapsed:.2f}s ({elapsed / 60:.2f} min)")
    print(f"  Rate        : {rate:,.0f}/s")
    print(f"{bar}")


# ══════════════════════════════════════════════════════════════════════════════
# § 19  UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

_CHARSET_PRESETS: Dict[str, str] = {
    "lower"  : string.ascii_lowercase,
    "upper"  : string.ascii_uppercase,
    "digits" : string.digits,
    "alpha"  : string.ascii_letters,
    "alnum"  : string.ascii_letters + string.digits,
    "hex"    : string.hexdigits[:16],
    "special": string.punctuation,
    "print"  : "".join(c for c in string.printable if c not in string.whitespace),
}


def build_charset(spec: str) -> str:
    """
    Build a deduplicated charset string from a comma-separated list of
    preset names and/or literal characters.

    Examples:  "digits"         →  0123456789
               "lower,digits"   →  abc...xyz0123456789
               "alnum,!@#"      →  letters + digits + !@#
    """
    charset = ""
    for token in spec.split(","):
        charset += _CHARSET_PRESETS.get(token.strip(), token.strip())
    seen: set = set()
    return "".join(c for c in charset if not (c in seen or seen.add(c)))


def estimate_brute(charset: str, min_len: int, max_len: int) -> int:
    return sum(len(charset) ** n for n in range(min_len, max_len + 1))


def auto_find_archive(directory: str = ".") -> Optional[str]:
    """Find a single supported archive in *directory*, or exit on ambiguity."""
    patterns = [f"*.{ext}" for ext in _REGISTRY] + ["*.lha"]
    found = sorted({f for pat in patterns for f in Path(directory).glob(pat)})
    if not found:
        return None
    if len(found) == 1:
        return str(found[0])
    print("[!] Multiple archives found — please specify one with -f:")
    for f in found:
        print(f"    {f}")
    sys.exit(1)


def offer_extraction(
    cracker:     ArchiveCracker,
    password:    str,
    archive_path: str,
    output_dir:  Optional[str] = None,
) -> None:
    """Prompt the user to extract the archive after a successful crack."""
    try:
        ans = input("\n[?] Extract files now? [Y/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return

    if ans == "n":
        print("[*] Skipping extraction.")
        return

    out = output_dir or (Path(archive_path).stem + "_extracted")
    print(f"[*] Extracting to: {out}/")
    if cracker.extract(password, out):
        print(f"[+] Done!  Files in: {out}/")
    else:
        print(f"[!] Extraction failed.  Try manually:")
        fmt = cracker.FORMAT_ID
        if fmt == "rar":
            print(f"    unrar x -p'{password}' '{archive_path}'")
        elif fmt == "7z":
            print(f"    7z x -p'{password}' '{archive_path}'")
        elif fmt == "zip":
            print(f"    unzip -P '{password}' '{archive_path}'")
        else:
            print(f"    Password: {password!r}   Archive: {archive_path}")


# ══════════════════════════════════════════════════════════════════════════════
# § 20  DEPENDENCY TABLE & BANNER
# ══════════════════════════════════════════════════════════════════════════════

_DEP_TABLE_STATIC = """\
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Dependency Installation Reference                         │
├──────────────┬───────────────────────────────┬────────────────────────────┤
│  Format      │  Python library                │  System package            │
├──────────────┼───────────────────────────────┼────────────────────────────┤
│  ZIP (AES)   │  pip install pyzipper          │  —                         │
│  RAR v4/v5   │  pip install rarfile           │  apt install unrar         │
│  7-Zip       │  pip install py7zr (fallback)  │  apt install 7zip          │
│  ACE         │  —                             │  apt install unace         │
│  ARJ         │  —                             │  apt install arj           │
│  CAB         │  —                             │  apt install cabextract    │
│  LZH/LHA     │  —                             │  apt install lhasa         │
├──────────────┴───────────────────────────────┴────────────────────────────┤
│  All-in-one:                                                                │
│    pip install pyzipper rarfile py7zr                                       │
│    sudo apt install unrar 7zip arj cabextract lhasa                         │
└─────────────────────────────────────────────────────────────────────────────┘"""


def _dep_table_full() -> str:
    out = _DEP_TABLE_STATIC
    out += "\n\nDefault cascade wordlist paths (✔ = found on this system)\n"
    out += "─" * 60 + "\n"

    sections = [
        ("Phase 1 & 2  rockyou", _ROCKYOU_PATHS),
        ("Phase 2      rules",   _BEST66_PATHS),
        ("Phase 3      broad",   _BROAD_PATHS),
    ]
    for label, paths in sections:
        out += f"\n  {label}:\n"
        for p in paths:
            mark = "✔" if Path(p).is_file() else "✘"
            out += f"    {mark}  {p}\n"
    return out


def print_banner() -> None:
    active = []
    if _pyzipper:               active.append("AES-ZIP")
    if _rarfile:                active.append("RAR")
    if _py7zr:                  active.append("7z(py)")
    for binary, label in [("7z","7z(bin)"), ("7za","7z(bin)"),
                           ("unace","ACE"), ("arj","ARJ"),
                           ("cabextract","CAB"), ("lhasa","LZH")]:
        if shutil.which(binary) and label not in active:
            active.append(label)

    active_str = "  ·  ".join(active) if active else "core (ZIP) only"
    print(f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         ArchiveAttack v7.0  —  Universal Archive Password Cracker            ║
║  Active : {active_str:<66}║
║  Modes  : Wordlist  ·  Hashcat rules  ·  Brute-force  ·  Multi-thread       ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")


# ══════════════════════════════════════════════════════════════════════════════
# § 21  CLI
# ══════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="archiveattack.py",
        description="Universal archive cracker — ZIP · RAR · 7z · ACE · ARJ · CAB · LZH",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""
Default behaviour (no -w / --brute flag)
─────────────────────────────────────────
  Runs a 3-phase cascade automatically:
    Phase 1 — rockyou.txt            plain
    Phase 2 — rockyou.txt + best66   rule-mangled variants
    Phase 3 — openwall.net-all.txt   broader seclists coverage

Examples
────────
  python3 archiveattack.py -f backup.rar              # 3-phase cascade
  python3 archiveattack.py -f vault.7z -w wl.txt      # single wordlist
  python3 archiveattack.py -f lock.zip -w wl.txt -r best64.rule -t 8
  python3 archiveattack.py -f lock.zip --brute --charset digits --min 4 --max 8
  python3 archiveattack.py -f backup.rar -P KnownPass # sanity-check
  python3 archiveattack.py --deps                     # show dep status

Charset presets for --charset (comma-separated or mixed with literals)
───────────────────────────────────────────────────────────────────────
  lower  upper  digits  alpha  alnum  hex  special  print
  Example: --charset "lower,digits,!@#"
        """,
    )
    p.add_argument("-f", "--file", metavar="ARCHIVE",
                   help="Archive to crack (auto-detected from CWD if omitted)")

    wl = p.add_argument_group("Wordlist mode (overrides default cascade)")
    wl.add_argument("wordlist", nargs="?", metavar="WORDLIST",
                    help="Wordlist path (positional)")
    wl.add_argument("-w", "--wordlist", dest="wordlist_flag", metavar="WORDLIST",
                    help="Wordlist path (flag, overrides positional)")
    wl.add_argument("-r", "--rule", metavar="RULE_FILE",
                    help="Hashcat rule file (.rule)")

    bf = p.add_argument_group("Brute-force mode")
    bf.add_argument("--brute", action="store_true",
                    help="Enable brute-force (ignores wordlist)")
    bf.add_argument("--charset", metavar="SPEC", default="alnum",
                    help="Character set (default: alnum)")
    bf.add_argument("--min", type=int, default=1, metavar="N",
                    help="Min password length (default: 1)")
    bf.add_argument("--max", type=int, default=8, metavar="N",
                    help="Max password length (default: 8)")

    gen = p.add_argument_group("Options")
    gen.add_argument("-P", "--password", metavar="PASSWORD",
                     help="Test a single known password and exit (sanity-check)")
    gen.add_argument("-o", "--output-dir", metavar="DIR",
                     help="Extraction directory (default: <archive_stem>_extracted)")
    gen.add_argument("-t", "--threads", type=int, default=4, metavar="N",
                     help="Worker threads (default: 4)")
    gen.add_argument("-v", "--verbose", action="store_true", default=True,
                     help="Show live progress (default: on)")
    gen.add_argument("-q", "--quiet", action="store_true",
                     help="Suppress live progress output")
    gen.add_argument("--deps", action="store_true",
                     help="Print dependency table with path availability and exit")
    return p


# ══════════════════════════════════════════════════════════════════════════════
# § 22  MAIN
# ══════════════════════════════════════════════════════════════════════════════

def _run_single_wordlist(
    cracker:    ArchiveCracker,
    wordlist:   str,
    rule_file:  Optional[str],
    threads:    int,
    verbose:    bool,
    output_dir: Optional[str],
    archive:    str,
) -> None:
    if not Path(wordlist).is_file():
        sys.exit(f"[!] Wordlist not found: {wordlist}")
    wl_mb = Path(wordlist).stat().st_size / 1_048_576

    rules: List[str] = []
    if rule_file:
        if not Path(rule_file).is_file():
            sys.exit(f"[!] Rule file not found: {rule_file}")
        rules = load_rules(rule_file)
        print(f"[*] Rules    : {len(rules)} from {Path(rule_file).name}")

    print(f"[*] Mode     : Wordlist")
    print(f"[*] Wordlist : {wordlist}  ({wl_mb:.1f} MB)")
    print(f"[*] Threads  : {threads}")
    _print_progress_header()

    progress = Progress("single")
    engine   = AttackEngine(cracker, threads=threads, verbose=verbose, progress=progress)
    result   = engine.run(wordlist_generator(wordlist, rules))
    progress.final_summary(result is not None, result)

    if result:
        offer_extraction(cracker, result, archive, output_dir)
    elif not engine.interrupted:
        _print_suggestions()


def _run_brute(
    cracker:    ArchiveCracker,
    charset_spec: str,
    min_len:    int,
    max_len:    int,
    threads:    int,
    verbose:    bool,
    output_dir: Optional[str],
    archive:    str,
) -> None:
    charset = build_charset(charset_spec)
    if not charset:
        sys.exit("[!] Empty charset — check your --charset argument.")
    if min_len < 1 or max_len < min_len:
        sys.exit("[!] --min must be ≥ 1 and --max must be ≥ --min.")

    total      = estimate_brute(charset, min_len, max_len)
    ch_display = charset if len(charset) <= 60 else charset[:57] + "…"

    print(f"[*] Mode     : Brute-force")
    print(f"[*] Charset  : {ch_display}  ({len(charset)} chars)")
    print(f"[*] Length   : {min_len}–{max_len} characters")
    print(f"[*] Max cands: {total:,}")
    print(f"[*] Threads  : {threads}")
    _print_progress_header()

    progress = Progress("brute")
    engine   = AttackEngine(cracker, threads=threads, verbose=verbose, progress=progress)
    result   = engine.run(bruteforce_generator(charset, min_len, max_len))
    progress.final_summary(result is not None, result)

    if result:
        offer_extraction(cracker, result, archive, output_dir)
    elif not engine.interrupted:
        _print_suggestions()


def _print_progress_header() -> None:
    print(f"\n  {'Attempts':>11}          Rate        Current candidate")
    print(f"  {'─'*11}  {'─'*14}  {'─'*53}")


def _print_suggestions() -> None:
    print("\n[*] Suggestions:")
    print("    - Try a larger wordlist: rockyou, seclists, crackstation")
    print("    - Add rules:   -r /usr/share/hashcat/rules/best64.rule")
    print("    - Digit PIN:   --brute --charset digits --min 4 --max 8")
    print("    - Short alpha: --brute --charset alnum  --min 4 --max 6")


def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    print_banner()

    if args.deps:
        print(_dep_table_full())
        sys.exit(0)

    # ── Resolve archive ──────────────────────────────────────────────────────
    archive = args.file
    if not archive:
        archive = auto_find_archive()
        if not archive:
            parser.error(
                "No archive specified and none found in the current directory.\n"
                "  Usage: python3 archiveattack.py -f <archive>"
            )
        print(f"[*] Auto-detected: {archive}")

    cracker    = build_cracker(archive)
    verbose    = args.verbose and not args.quiet
    output_dir = args.output_dir

    # ── -P  single-password sanity-check ─────────────────────────────────────
    if args.password:
        pw = args.password
        print(f"[*] Mode     : Single-password test")
        print(f"[*] Password : {pw!r}")
        print(f"[*] Testing...", end="  ", flush=True)
        ok = cracker.test_password(pw)
        bar = "=" * 60
        if ok:
            print(f"\n\n{bar}")
            print(f"  [+]  CORRECT  --  password works: {pw!r}")
            print(f"{bar}")
            offer_extraction(cracker, pw, archive, output_dir)
        else:
            print(f"\n\n{bar}")
            print(f"  [-]  WRONG    --  '{pw}' did not open the archive")
            print(f"{bar}")
            sys.exit(1)
        return

    # ── Brute-force mode ─────────────────────────────────────────────────────
    if args.brute:
        _run_brute(
            cracker, args.charset, args.min, args.max,
            args.threads, verbose, output_dir, archive,
        )
        return

    # ── Explicit wordlist (-w or positional) ─────────────────────────────────
    wordlist = args.wordlist_flag or args.wordlist
    if wordlist:
        _run_single_wordlist(
            cracker, wordlist, args.rule,
            args.threads, verbose, output_dir, archive,
        )
        return

    # ── Default: 3-phase cascade ──────────────────────────────────────────────
    print(f"[*] Mode     : Default cascade ({len(DEFAULT_CASCADE)} phases)")
    print(f"[*] Threads  : {args.threads}")

    result = run_cascade(
        cracker = cracker,
        phases  = DEFAULT_CASCADE,
        threads = args.threads,
        verbose = verbose,
    )

    if result:
        offer_extraction(cracker, result, archive, output_dir)
    else:
        _print_suggestions()


if __name__ == "__main__":
    main()
