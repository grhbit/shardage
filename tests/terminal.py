"""Unix PTY regression tests. Run after cargo build --release."""
import errno
import os
import pty
import re
import select
import signal
import tempfile
import termios
import time
from pathlib import Path

EXE = str(Path(__file__).resolve().parents[1] / "target/release/shardage")
TEXT = "  Hello 세상!\u200b  ".encode()


class Session:
    def __init__(self, *args):
        self.pid, self.fd = pty.fork()
        if not self.pid:
            termios.tcsetwinsize(0, (24, 54))
            os.environ["TERM"] = "xterm-256color"
            os.execv(EXE, [EXE, *args])
        self.buffer = b""

    def until(self, marker):
        while marker not in self.buffer:
            assert select.select([self.fd], [], [], 10)[0], (marker, self.buffer[-80:])
            chunk = os.read(self.fd, 8192)
            assert chunk, self.buffer[-80:]
            self.buffer += chunk
        end = self.buffer.index(marker) + len(marker)
        result, self.buffer = self.buffer[:end], self.buffer[end:]
        return result

    def send(self, data):
        os.write(self.fd, data)

    def line(self, data):
        self.send(data + b"\r")

    def finish(self, success=True):
        deadline = time.monotonic() + 10
        while True:
            pid, code = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                break
            assert time.monotonic() < deadline, "process did not exit"
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    os.read(self.fd, 8192)
                except OSError as e:
                    if e.errno != errno.EIO:
                        raise
        assert os.WIFEXITED(code) and (code == 0) == success
        flags = termios.tcgetattr(self.fd)[3]
        for flag in (termios.ECHO, termios.ICANON, termios.ISIG):
            assert flags & flag, flag
        os.close(self.fd)


def test_password(path):
    for data, error in [
        (b"a\tb\r", b"tabs are not allowed"),
        (b"\x1b[200~a\tb\x1b[201~", b"control character"),
        (b"\x1b[200~one\xfftwo\x1b[201~", b"ambiguous UTF-8"),
        (b"\x03", b"cancelled"),
        (b"\x1b", b"cancelled"),
    ]:
        app = Session("seal", path)
        app.until(b"Master passphrase: ")
        app.send(data)
        app.until(error)
        app.finish(False)
        assert not os.path.exists(path)


F2 = b"\x1bOQ"
F3 = b"\x1bOR"
F4 = b"\x1bOS"
ESC = b"\x1b"


def check_sheet(app, full):
    app.until(b"[F3] Finish")
    app.send(F2)
    app.until(b"[A] All 33")
    app.send(b"a" if full else b"4")


def export_sheet(app, path, error=False):
    app.send(F4)
    app.until(b"Destination filename")
    app.line(os.fsencode(path))
    if error:
        app.until(b"Save failed:")
        app.send(ESC)
        return
    app.until(b"Absolute destination:")
    assert os.fsencode(Path(path).resolve()) in app.until(b"[y/N]")
    assert not Path(path).exists()
    app.send(b"y")


def test_exports(directory):
    backup = Path(directory) / "encrypted.age"
    paths = [Path(directory) / f"sheet {i}.txt" for i in range(3)]
    app = Session("seal", backup)
    for prompt in (b"Master passphrase: ", b"Repeat master passphrase: "):
        app.until(prompt)
        app.line(TEXT)
    app.until(b"[Esc] Cancel")
    original = Path(directory) / "usb"
    moved = Path(directory) / "removed"
    original.mkdir()
    app.send(F4)
    app.until(b"Destination filename")
    app.line(os.fsencode(original / "share.txt"))
    app.until(b"[y/N]")
    original.rename(moved)
    original.mkdir()
    app.send(b"y")
    app.until(b"destination changed")
    assert not list(original.iterdir()) and not list(moved.iterdir())
    app.send(ESC)
    app.until(b"[Esc] Cancel")
    export_sheet(app, backup, error=True)
    assert not backup.exists()
    app.until(b"[Esc] Cancel")
    for i, path in enumerate(paths):
        app.send(str(i+1).encode())
        export_sheet(app, path)
        out = app.until(b"[Esc] Cancel")
        assert b"No     Yes" in out and b"Read down columns" not in out
        data = path.read_bytes()
        assert re.fullmatch(rb"[a-z]{4,8}( [a-z]{4,8}){32}\n", data)
        assert path.stat().st_mode & 0o077 == 0
        if i == 0:
            export_sheet(app, path, error=True)
            app.until(b"[Esc] Cancel")
            assert path.read_bytes() == data
    app.send(F3)
    app.until(b"Unchecked sheets: 3 of 3.")
    app.until(b"Save anyway? [y/N]")
    app.line(b"")
    app.until(b"[Esc] Cancel")
    assert not backup.exists()
    app.send(F3)
    app.until(b"Save anyway? [y/N]")
    app.send(b"y")
    app.until(b"Sealed.")
    app.finish()
    restored = Path(directory) / "restored.txt"
    app = Session("derive", "--share", paths[0], "-s", paths[1])
    app.until(b"Loaded 2/2")
    app.until(b"[Esc] Exit")
    alias = Path(directory) / "alias"
    alias.symlink_to(directory, target_is_directory=True)
    app.send(F4)
    app.until(b"Destination filename")
    for invalid in ["bad\u202ename".encode(), b"x" * 4097]:
        app.send(b"\x1b[200~" + invalid + b"\x1b[201~")
        app.until(b"Press Ctrl+U to reset.")
        app.send(b"\x15")
        app.until(b"Destination filename")
    app.line(os.fsencode(os.path.relpath(alias / restored.name)))
    app.until(b"Absolute destination:")
    assert b"|" + os.fsencode(restored.resolve()) + b"|" in app.until(b"[y/N]")
    alias.unlink()
    other = Path(directory) / "other"
    other.mkdir()
    alias.symlink_to(other, target_is_directory=True)
    app.send(b"y")
    app.until(b"[Esc] Exit")
    app.send(F3)
    app.finish()
    assert restored.read_bytes() == paths[2].read_bytes()
    bom = b"\xef\xbb\xbf"
    with_bom = Path(directory) / "bom.txt"
    with_bom.write_bytes(bom + paths[0].read_bytes())
    app = Session("verify", backup, "-s", with_bom, "--share", restored)
    app.until(b"Original master passphrase: ")
    app.line(TEXT)
    app.until(b"Verified.")
    app.finish()

    app = Session("open", backup, "-s", paths[0])
    app.until(b"Loaded 1/2")
    app.until(b"01/33")
    app.line(restored.read_bytes().strip())
    app.until(b"|" + TEXT + b"|")
    app.line(b"")
    app.finish()

    embedded = Path(directory) / "embedded.txt"
    embedded.write_bytes(paths[0].read_bytes().replace(b" ", b" " + bom, 1))
    invalid = Path(directory) / "bad.txt"
    invalid.write_text("private-word " * 33)
    big = Path(directory) / "big.txt"
    big.write_bytes(b"a" * 8193)
    fifo = Path(directory) / "pipe"
    os.mkfifo(fifo)
    for args, marker in [
        (["-s", paths[0], "-s", paths[0]], b"Duplicate share"),
        (["-s", paths[0], "-s", paths[1], "-s", restored], b"Too many share files"),
        (["-s", embedded], b"unknown mnemonic word"),
        (["--share", invalid], b"unknown mnemonic word"),
        (["-s", big], b"share file too large"),
        (["-s", fifo], b"expected a regular file"),
        (["--share"], b"expected a file path"),
    ]:
        app = Session("open", backup, *args)
        assert b"private-word" not in app.until(marker)
        app.finish(False)


def test_cancel(directory):
    path = os.path.join(directory, "discard.age")
    app = Session("seal", path)
    app.until(b"Master passphrase: ")
    app.line(TEXT)
    app.until(b"Repeat master passphrase: ")
    app.line(TEXT)
    app.until(b"[Esc] Cancel")
    app.send(F3)
    app.until(b"Show or save every sheet first.")
    exported = Path(directory) / "cancelled.txt"
    export_sheet(app, exported)
    app.until(b"[Esc] Cancel")
    app.send(ESC)
    app.until(b"Saved sheets remain. [y/N]")
    app.line(b"")
    app.until(b"[Esc] Cancel")
    app.send(ESC)
    app.until(b"Saved sheets remain. [y/N]")
    app.send(b"y")
    app.finish(False)
    assert len(exported.read_bytes().split()) == 33
    exported.unlink()
    assert not os.listdir(directory)


def test_interrupts(directory):
    path = os.path.join(directory, "cancelled.age")
    for phase in ("password", "sheet", "check"):
        app = Session("seal", path)
        app.until(b"Master passphrase: ")
        if phase != "password":
            app.line(TEXT)
            app.until(b"Repeat master passphrase: ")
            app.line(TEXT)
            app.until(b"[Esc] Cancel")
            assert not os.path.exists(path)
            staged, = Path(directory).iterdir()
            assert staged.read_bytes().startswith(b"age-encryption.org/v1")
            app.line(b"")
            app.until(b"[Enter/Esc] Back")
            if phase == "check":
                app.line(b"")
                check_sheet(app, False)
                app.until(b"Check 1/4")
        os.kill(app.pid, signal.SIGTERM)
        if phase != "password":
            app.until(b"\x1b[?1049l")
        app.finish(False)
        assert not os.listdir(directory)


def test_invalid_inputs(directory):
    with tempfile.TemporaryDirectory(dir=directory) as root:
        fifo = Path(root) / "pipe"
        os.mkfifo(fifo)
        invalid = Path(root) / "invalid"
        invalid.write_bytes(b"not an age backup")
        for command, path in [
            ("seal", "-h"), ("open", "-x"),
            ("seal", root + "/backup.age/"),
            ("open", fifo), ("verify", invalid),
        ]:
            app = Session(command, path)
            output = app.until(b"shardage:")
            assert b"Master passphrase:" not in output
            assert b"Enter all 33 words" not in output
            app.finish(False)


def test_missing_parent(directory):
    app = Session("seal", os.path.join(directory, "missing", "test.age"))
    output = app.until(b"shardage:")
    assert b"Master passphrase:" not in output
    app.finish(False)


def seal(path, strict, collision=False, skip_last=False):
    app = Session("seal", path)
    app.until(b"Master passphrase: ")
    app.line(TEXT)
    assert TEXT not in app.until(b"Repeat master passphrase: ")
    app.send(b"\x1b[200~" + TEXT + b"\x1b[201~\r")
    sheets = []
    for i in range(3):
        app.until(b"[Esc] Cancel")
        app.line(str(i+1).encode())
        output = app.until(b"[Enter/Esc] Back")
        assert TEXT not in output
        if collision and i == 0:
            Path(path).write_bytes(b"existing file")
        plain = re.sub(rb"\x1b\[[?;0-9]*[A-Za-z]", b"", output)
        words = re.findall(rb"\d\d ([a-z]{4,8})", plain.split(b"Read down columns")[-1])
        assert len(words) == 33
        parts = [w[:4] for w in words]
        sheets.append(parts)
        app.line(b"")
        if skip_last and i == 2:
            break
        check_sheet(app, strict)
        if strict:
            app.until(b"01/33")
            app.line(b" ".join(parts))
        else:
            for j in range(1, 5):
                app.until(f"Check {j}/4   Word ".encode())
                index = int(app.until(b"  ").strip()) - 1
                if j == 1:
                    app.send(b"sy")
                    app.until(b"sy  4 matches")
                    app.send(b"\x7f\x7f")
                app.line(parts[index])
    app.until(b"[F3] Finish")
    app.send(F3)
    if skip_last:
        app.until(b"Unchecked sheets: 1 of 3.")
        app.until(b"Save anyway? [y/N]")
        assert not os.path.exists(path)
        app.send(b"y")
    if collision:
        app.finish(False)
        assert Path(path).read_bytes() == b"existing file"
        Path(path).unlink()
        return
    app.until(b"Sealed.")
    app.finish()
    return sheets


def recover(path, sheets, early):
    app = Session("derive")
    app.until(b"DERIVE  /")
    for i in (2, 0):
        app.until(b"01/33")
        app.line(b" ".join(sheets[i]))
    app.until(b"[Esc] Exit")
    app.line(b"1")
    app.until(b"Choose an available")
    app.line(b"2")
    app.until(b"Sheet 2     33 words")
    app.until(b"[Enter/Esc] Back")
    app.send(ESC)
    check_sheet(app, True)
    app.until(b"01/33")
    app.send(ESC)
    check_sheet(app, True)
    app.until(b"01/33")
    app.line(b" ".join(sheets[1]))
    app.until(b"33/33")
    app.until(b"[Esc] Exit")
    app.send(ESC)
    app.until(b"entered sheets? [y/N]")
    app.send(b"n")
    app.until(b"33/33")
    app.line(b"16")
    app.until(b"Sheet 16     33 words")
    app.until(b"[Enter/Esc] Back")
    app.line(b"")
    app.until(b"[Esc] Exit")
    app.send(ESC)
    app.until(b"entered sheets? [y/N]")
    app.send(b"y")
    app.finish()

    app = Session("verify", path)
    app.until(b"01/33")
    app.line(b" ".join(sheets[0][:5]))
    app.until(b"06/33")
    app.send(b"abc" + b"\x7f" * 30 + b"sy")
    app.until(b"06/33  sy")
    app.send(b"\x1b[D")
    app.until(b"Clear word first")
    app.send(b"\x7f\x7f\x1b[D")
    app.until(b"05/33")
    app.line(b" ".join(sheets[0][4:]))
    app.until(b"Accepted 1/2")
    app.until(b"01/33")
    wrong = b"acid" if sheets[1][0] != b"acid" else b"acne"
    app.line(b" ".join([wrong] + sheets[1][1:4]))
    app.until(b"Different backup")
    app.line(b" ".join(sheets[1]))
    app.until(b"Accepted 2/2")
    assert not termios.tcgetattr(app.fd)[3] & termios.ECHO
    if early:
        app.line(TEXT)
    assert TEXT not in app.until(b"Original master passphrase: ")
    if not early:
        app.line(b"")
        app.until(b"Original master passphrase: ")
        partial = TEXT[:7]
        app.line(partial)
        assert partial not in app.until(b"Passphrase mismatch.")
        app.until(b"Original master passphrase: ")
        app.line(TEXT)
    assert TEXT not in app.until(b"Verified.")
    app.finish()

    app = Session("derive")
    for i in (0, 1):
        app.until(b"01/33")
        app.line(b" ".join(sheets[i]))
    app.until(b"[Esc] Exit")
    app.line(b"15")
    app.until(b"Sheet 15     33 words")
    plain = re.sub(rb"\x1b\[[?;0-9]*[A-Za-z]", b"", app.until(b"[Enter/Esc] Back"))
    extra = re.findall(rb"\d\d ([a-z]{4,8})", plain)
    assert len(extra) == 33
    app.line(b"")
    app.until(b"[F3] Finish")
    app.send(F3)
    app.finish()

    app = Session("open", path)
    if early:
        sheets = [None, sheets[0], extra]
    app.until(b"01/33")
    app.line(b" ".join(sheets[1]))
    app.until(b"Accepted 1/2")
    app.until(b"01/33")
    app.line(b" ".join(sheets[2]))
    app.until(b"Bidi or invisible characters")
    app.until(b"|" + TEXT + b"|")
    app.send(b"\x1bOR")  # F3
    app.until(b"Left/Right to page")
    dump = app.until(b"[F3] Text").removesuffix(b"[F3] Text")
    assert bytes.fromhex(dump.decode("ascii")) == TEXT
    app.send(b"\x1bOR")
    app.until(b"|" + TEXT + b"|")
    app.line(b"")
    app.until(b"\x1b[?1049l")
    app.finish()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test_invalid_inputs(directory)
        test_missing_parent(directory)
        test_cancel(directory)
        test_interrupts(directory)
        seal(os.path.join(directory, "race.age"), False, collision=True)
        assert not os.listdir(directory)
        path = os.path.join(directory, "partial.age")
        sheets = seal(path, False, skip_last=True)
        assert Path(path).read_bytes().startswith(b"age-encryption.org/v1")
        Path(path).unlink()
        app = Session("reseal", path)
        app.until(b"RESEAL  /")
        app.until(b"01/33")
        app.send(b" ".join(sheets[0][:4]) + b" ")
        assert b"Header: 2 required" in app.until(b"05/33")
        for word, expected in [(sheets[0][3], None), (b"academic", 1), (sheets[0][3], 2)]:
            app.send(b"\x1b[D")
            app.until(b"04/33")
            app.send(word + b" ")
            output = app.until(b"05/33")
            if expected is None:
                assert b"Header:" not in output
            else:
                assert f"Header: {expected} required".encode() in output
        app.line(b" ".join(sheets[0][4:]))
        app.until(b"01/33")
        app.line(b" ".join(sheets[1]))
        app.until(b"Master passphrase: ")
        app.line(TEXT)
        assert TEXT not in app.until(b"Repeat master passphrase: ")
        app.line(TEXT)
        assert TEXT not in app.until(b"Resealed.")
        app.finish()
        app = Session("verify", path)
        for i in (1, 2):
            app.until(b"01/33")
            app.line(b" ".join(sheets[i]))
        app.until(b"Original master passphrase: ")
        app.line(TEXT)
        assert TEXT not in app.until(b"Verified.")
        app.finish()
        test_exports(directory)
        for strict in (False, True):
            path = os.path.join(directory, f"{strict}.age")
            test_password(path)
            recover(path, seal(path, strict), early=not strict)
    print("Terminal regressions passed")
