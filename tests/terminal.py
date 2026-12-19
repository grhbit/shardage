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

EXE = str(Path(__file__).resolve().parents[1] / "target/release/slip39")
TEXT = "  Hello 세상!  ".encode()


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
ESC = b"\x1b"


def check_sheet(app, full):
    app.until(b"[F3] Finish")
    app.send(F2)
    app.until(b"[A] All 33")
    app.send(b"a" if full else b"4")


def test_cancel(directory):
    path = os.path.join(directory, "discard.age")
    app = Session("seal", path)
    app.until(b"Master passphrase: ")
    app.line(TEXT)
    app.until(b"Repeat master passphrase: ")
    app.line(TEXT)
    app.until(b"[Esc] Cancel")
    app.send(F3)
    app.until(b"Unchecked sheets: 3 of 3.")
    app.until(b"Save anyway? [y/N]")
    app.line(b"")
    app.until(b"[Esc] Cancel")
    assert not os.path.exists(path)
    app.send(ESC)
    app.until(b"without saving? [y/N]")
    app.line(b"")
    app.until(b"[Esc] Cancel")
    app.send(ESC)
    app.until(b"without saving? [y/N]")
    app.send(b"y")
    app.finish(False)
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


def test_missing_parent(directory):
    app = Session("seal", os.path.join(directory, "missing", "test.age"))
    output = app.until(b"slip39:")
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
    app.until(b"|" + TEXT + b"|")
    app.send(b"\x1bOR")  # F3
    app.until(TEXT.hex(" ").encode())
    app.send(b"\x1bOR")
    app.until(b"|" + TEXT + b"|")
    app.line(b"")
    app.until(b"\x1b[?1049l")
    app.finish()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test_missing_parent(directory)
        test_cancel(directory)
        test_interrupts(directory)
        seal(os.path.join(directory, "race.age"), False, collision=True)
        assert not os.listdir(directory)
        path = os.path.join(directory, "partial.age")
        seal(path, False, skip_last=True)
        assert Path(path).read_bytes().startswith(b"age-encryption.org/v1")
        for strict in (False, True):
            path = os.path.join(directory, f"{strict}.age")
            test_password(path)
            recover(path, seal(path, strict), early=not strict)
    print("Terminal regressions passed")
