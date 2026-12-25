"""What the helper does differently on macOS, Linux and Windows, in one
place (owner, 2026-10-28: the helper runs on every host).

Each function is one thing the helper needs from the computer it runs on,
with a branch per host. The callers never ask which host this is; a test
walks the sources and fails on a host check anywhere else, because the
checks used to be scattered over six files and Windows was missed by all
of them: `--ensure` never started a relay there, its lock import failing
silently into "another session is starting the helper".

The POSIX branch of every function is the code it replaced, moved, not
changed. Standard library only, Python 3.9, nothing at import and no process
module loaded until a function needs it: the hook imports this on every
prompt (TestTheHookStaysFast). The host is read at each call, never cached,
so a test can stand in for another one by setting ``sys.platform``.
"""
import os
import signal
import sys
import time


def is_windows():
    return sys.platform == "win32"


def is_mac():
    return sys.platform == "darwin"


def native_windows():
    """What this interpreter can do, as opposed to which host a test stands
    in for: a suite that sets ``sys.platform`` to "darwin" on a Windows
    runner still has no fcntl, and its signal 0 still interrupts the
    console. Locks, signals, processes and sockets go by this; which
    command or file the helper writes goes by `is_windows()`/`is_mac()`."""
    return os.name == "nt"


# ---- locks -------------------------------------------------------------------

def try_lock(descriptor):
    """Take an exclusive lock on an open file without waiting. True when
    taken, False when someone else holds it; any other failure raises
    OSError. A crash releases it: the operating system drops it with the
    process, on every host."""
    if native_windows():
        import msvcrt
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            return True
        except OSError as error:
            # EACCES, or EDEADLOCK (36) once its own retries ran out.
            if error.errno in (13, 36):
                return False
            raise
    import errno
    import fcntl
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EAGAIN):
            return False
        raise


def lock(descriptor):
    """Take an exclusive lock, waiting for it. Never raises on contention."""
    if native_windows():
        import msvcrt
        import time
        os.lseek(descriptor, 0, os.SEEK_SET)
        while True:
            try:
                msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
                return
            except OSError as error:
                # LK_LOCK gives up after ten one-second tries; anything but
                # contention is a real failure, never a reason to spin.
                if error.errno not in (13, 36):
                    raise
                time.sleep(0.1)
    import fcntl
    fcntl.flock(descriptor, fcntl.LOCK_EX)


def unlock(descriptor):
    """Let a lock go. Never raises."""
    try:
        if native_windows():
            import msvcrt
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:
        pass


# ---- processes ---------------------------------------------------------------

#: How to read what git, claude or codex prints: they write UTF-8 on every
#: computer. Without it Windows' own code page is used, and a letter that
#: page lacks (a Polish L with a stroke in a home folder's name) ends the
#: whole read.
UTF8 = {"encoding": "utf-8", "errors": "replace"}

_STILL_ACTIVE = 259
_QUERY_LIMITED = 0x1000
_ACCESS_DENIED = 5


def _windows_process_state(pid):
    """True running, False gone, None exists but is not ours to ask."""
    import ctypes
    # Its own handle on kernel32, typed: a HANDLE is pointer-sized, and the
    # error code is read where ctypes kept it, not after other calls ran.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
    kernel.GetExitCodeProcess.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong))
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel.OpenProcess(_QUERY_LIMITED, False, int(pid))
    if not handle:
        return None if ctypes.get_last_error() == _ACCESS_DENIED else False
    try:
        code = ctypes.c_ulong()
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
            return None
        return code.value == _STILL_ACTIVE
    finally:
        kernel.CloseHandle(handle)


def pid_alive(pid):
    """True when ``pid`` runs and this user may signal it. Never raises.

    Not ``os.kill(pid, 0)`` on Windows: there signal 0 is CTRL_C_EVENT,
    which interrupts every process on the console instead of asking."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if native_windows():
        try:
            return _windows_process_state(pid) is True
        except (OSError, AttributeError):
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def pid_exists(pid):
    """True while ``pid`` names a process, whoever owns it. Never raises."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if native_windows():
        try:
            return _windows_process_state(pid) is not False
        except (OSError, AttributeError):
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def reap(pid):
    """Collect a finished child of ours, so it is not left a zombie. POSIX
    only; Windows keeps no zombies. Never raises."""
    if native_windows():
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass


def stop(pid, hard=False):
    """Ask ``pid`` to stop (TERM), or make it (KILL). True when the signal
    was delivered. On Windows both end the process: there is no TERM a
    console-less process can catch. Never raises."""
    signum = signal.SIGTERM
    if hard:
        signum = getattr(signal, "SIGKILL", signal.SIGTERM)
    try:
        os.kill(int(pid), signum)
        return True
    except (OSError, ValueError, TypeError):
        return False


def stop_tree(pid, run=None):
    """End ``pid`` and every process it started, at once. On POSIX the pid
    must lead its own session (``start_new_session``), whose group is
    killed whether or not the leader has already exited; on Windows
    `taskkill /T` walks the tree, since a group there cannot be signalled
    and killing a launcher (`codex.cmd`) left its child running
    (2026-11-22 review). True when it was asked. Never raises."""
    try:
        pid = int(pid)
        if pid <= 1:
            return False
        if native_windows():
            import subprocess
            run = subprocess.run if run is None else run
            run(["taskkill", "/T", "/F", "/PID", str(pid)], capture_output=True,
                timeout=10, creationflags=0x08000000)      # CREATE_NO_WINDOW
            return True
        os.killpg(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        return True
    except Exception:   # noqa: BLE001 — a process already gone, or no taskkill
        return False


# Windows: a new process group with no console, and out of the job Claude
# Code's process tree runs in, so the relay outlives the session that
# started it. Breaking away is refused inside a job that forbids it, so the
# spawn is retried without it.
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def pseudo_terminal(columns=1000, rows=50):
    """A pseudo-terminal (main end, program's end) of the given size, or
    None where there is none (Windows). For a program that reads only from
    a terminal: Claude Code's sign-in ignored a pipe (2026-12-10)."""
    if is_windows():
        return None
    try:
        import fcntl
        import pty
        import struct
        import termios
        main, program = pty.openpty()
        fcntl.ioctl(program, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        return main, program
    except Exception:  # noqa: BLE001 — no terminal; the caller does without
        return None


def popen_detached(command, **kwargs):
    """``subprocess.Popen`` for a child that outlives this process: its own
    session on POSIX, its own process group and no console on Windows.
    Raises what Popen raises."""
    import subprocess
    if not native_windows():
        return subprocess.Popen(command, start_new_session=True, **kwargs)
    flags = _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    try:
        return subprocess.Popen(command, creationflags=flags | _CREATE_BREAKAWAY_FROM_JOB,
                                **kwargs)
    except OSError:
        return subprocess.Popen(command, creationflags=flags, **kwargs)


def current_user():
    """This user's id as the process list writes it: the uid on POSIX, the
    account name on Windows. None when it cannot be told."""
    if native_windows():
        name = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        if not name:
            return None
        return ("%s\\%s" % (domain, name)) if domain else name
    return str(os.getuid())


def _windows_processes():
    """(pid, owner, command) from CIM: the owner only where Windows tells a
    normal user, which is its own processes. Never raises."""
    import subprocess
    # UTF-8 both ends: read in the console's code page, one process with a
    # non-ASCII command line raised through every caller (2026-11-01 review).
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "Get-CimInstance Win32_Process | ForEach-Object {"
        " $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner;"
        " $u = if ($o.User) { if ($o.Domain) { \"$($o.Domain)\\$($o.User)\" } else { $o.User } } else { '' };"
        " \"{0}`t{1}`t{2}\" -f $_.ProcessId, $u, $_.CommandLine }")
    try:
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                              "-Command", script], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=30).stdout or ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    found = []
    for line in out.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[0].strip().isdigit() and parts[2].strip():
            found.append((int(parts[0]), parts[1].strip() or None, parts[2].strip()))
    return found


def processes():
    """(pid, owner, command) of every process this user can see. The owner
    is comparable with `current_user()`. Never raises; [] when the list
    cannot be read."""
    import subprocess
    if native_windows():
        return _windows_processes()
    try:
        # Any program's own words are in here, in any encoding: one Linux
        # process with a byte that is not UTF-8 raised through every caller.
        out = subprocess.run(["ps", "-axo", "pid=,uid=,command="], capture_output=True,
                             encoding="utf-8", errors="replace", timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit():
            found.append((int(parts[0]), parts[1], parts[2]))
    return found


def command_of(pid):
    """The command line ``pid`` runs, or "" when it cannot be read."""
    import subprocess
    if native_windows():
        return next((command for found, _, command in _windows_processes()
                     if found == int(pid)), "")
    try:
        return subprocess.run(["ps", "-o", "command=", "-p", str(int(pid))],
                              capture_output=True, encoding="utf-8", errors="replace",
                              timeout=5).stdout.strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def split_command_line(line, windows):
    """The words of one command line, as the program it starts reads them.

    ``windows``: by the rules a Windows program's C runtime splits its own
    command line with (CommandLineToArgvW's), which is the form Windows
    keeps for a process: Popen joined the words with
    `subprocess.list2cmdline`, quoting any with a space. Otherwise as a
    POSIX shell reads a line (`shlex.split`, which raises ValueError on an
    unclosed quote). Note that `ps` shows neither: it joins the words with
    spaces and quotes nothing, so its lines are matched as they stand.
    The rules are a parameter, not the host, so each is tested on every
    host. Pure."""
    if not windows:
        import shlex
        return shlex.split(line)
    words, i, n = [], 0, len(line)
    # The program: to the closing quote if it opens with one, else to the
    # first space or tab; a backslash is only a backslash here.
    if line.startswith('"'):
        end = line.find('"', 1)
        end = n if end < 0 else end
        words.append(line[1:end])
        i = end + 1
    else:
        while i < n and line[i] not in " \t":
            i += 1
        words.append(line[:i])
    while True:
        while i < n and line[i] in " \t":
            i += 1
        if i >= n:
            return words
        word, quoted = [], False
        while i < n and (quoted or line[i] not in " \t"):
            if line[i] == "\\":
                end = i
                while end < n and line[end] == "\\":
                    end += 1
                if end < n and line[end] == '"':
                    # 2n backslashes and a quote: n of them, and the quote
                    # opens or closes; 2n + 1: n of them and a real quote.
                    word.append("\\" * ((end - i) // 2))
                    if (end - i) % 2:
                        word.append('"')
                        end += 1
                else:
                    word.append(line[i:end])
                i = end
            elif line[i] == '"':
                if quoted and line[i + 1:i + 2] == '"':
                    word.append('"')                    # "" inside quotes
                    i += 2
                else:
                    quoted = not quoted
                    i += 1
            else:
                word.append(line[i])
                i += 1
        words.append("".join(word))


def pids_running(needle):
    """Pids of this user's processes whose command line contains
    ``needle``, as ``pgrep -f`` finds them. Never raises."""
    import subprocess
    if not native_windows():
        try:
            out = subprocess.run(["pgrep", "-f", needle], capture_output=True,
                                 text=True, timeout=5).stdout
            return [int(word) for word in out.split() if word.isdigit()]
        except (OSError, subprocess.SubprocessError):
            return []
    me = current_user()
    return [pid for pid, owner, command in _windows_processes()
            if needle in command and (owner is None or owner == me)]


def _windows_listeners():
    """{port: pid} for every TCP listener on this machine, IPv4 and IPv6,
    from Windows' own table (GetExtendedTcpTable): no process to start and
    no console to wait on. None when the table cannot be read."""
    import ctypes
    import socket
    import struct
    try:
        table_of = ctypes.windll.iphlpapi.GetExtendedTcpTable
    except (AttributeError, OSError):
        return None
    found = {}
    # (family, row size, offset of the local port, offset of the pid) for
    # MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID; 3 asks for listeners.
    for family, size, port_at, pid_at in ((2, 24, 8, 20), (23, 56, 20, 52)):
        needed = ctypes.c_ulong(0)
        table_of(None, ctypes.byref(needed), False, family, 3, 0)
        for _ in range(3):
            buffer = ctypes.create_string_buffer(needed.value + 4096)
            needed = ctypes.c_ulong(len(buffer))
            status = table_of(buffer, ctypes.byref(needed), False, family, 3, 0)
            if status != 122:                    # ERROR_INSUFFICIENT_BUFFER: grew
                break
        if status != 0:
            return None
        raw = buffer.raw
        for row in range(struct.unpack_from("<I", raw, 0)[0]):
            base = 4 + row * size
            port = socket.ntohs(struct.unpack_from("<I", raw, base + port_at)[0] & 0xFFFF)
            found.setdefault(port, struct.unpack_from("<I", raw, base + pid_at)[0])
    return found


def listener_pid(port):
    """The pid listening on this machine's TCP ``port``, or None."""
    import subprocess
    if native_windows():
        try:
            table = _windows_listeners()
        except (OSError, ValueError):
            table = None
        if table is not None:
            return table.get(int(port))
        try:
            out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True,
                                 text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        for line in out.splitlines():
            parts = line.split()
            if (len(parts) >= 5 and parts[3].upper() == "LISTENING"
                    and parts[1].rsplit(":", 1)[-1] == str(port) and parts[4].isdigit()):
                return int(parts[4])
        return None
    try:
        done = subprocess.run(["lsof", "-nP", "-iTCP:%d" % port, "-sTCP:LISTEN", "-t"],
                              capture_output=True, text=True, timeout=5)
        first = done.stdout.split()
        return int(first[0]) if first else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


# ---- listening sockets -------------------------------------------------------

def claim_port_alone(server):
    """Before a socketserver binds: no second listener may share its port.

    POSIX's SO_REUSEADDR, which socketserver sets, only lets a restarted
    relay take its port back from TIME_WAIT. Windows' lets a second live
    server bind the same port beside the first, so two relays both
    "started" and a port race never failed (2026-10-28). There the port is
    claimed exclusively instead."""
    if not native_windows():
        return
    import socket
    server.allow_reuse_address = False
    server.socket.setsockopt(socket.SOL_SOCKET,
                             getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1)


def something_listens(port, host="127.0.0.1", timeout=1.0):
    """True while something listens on ``port``. Unknown counts as yes:
    this answers "may I bind?", and a maybe is a no.

    Windows does not refuse a connection to a closed loopback port at
    once: it retries the handshake for about two seconds, so a one-second
    try timed out and every free port read as taken; --ensure then never
    started a relay there (2026-10-28). There the listener table is read
    instead, and asked longer when it cannot be."""
    import socket
    if native_windows():
        try:
            table = _windows_listeners()
        except (OSError, ValueError):
            table = None
        if table is not None:
            return int(port) in table
        timeout = max(timeout, 3.0)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
        # The maybe: something is there, slowly, or too full to take the
        # call. A relay on its way out resets new callers while it still
        # holds the port, and that read as free: its replacement started
        # beside it without the encrypted port or the away route
        # (2026-12-16).
        return True
    except OSError:
        return False                    # refused: nothing is listening


# ---- announcing this computer on the network ----------------------------------
#
# macOS ships dns-sd and some Linux systems have avahi-publish; Windows has
# neither, and Ubuntu's desktop only the half that listens. There nothing
# told the watch where the computer was, so setup stopped at its last step
# (2026-12-17). Announcer says it itself, in multicast DNS (RFC 6762 and
# 6763), the one language the watch listens for.

MDNS_GROUP, MDNS_PORT = "224.0.0.251", 5353
_A, _PTR, _TXT, _SRV, _ANY = 1, 12, 16, 33, 255
_META = ("_services", "_dns-sd", "_udp", "local")


def _dns_name(labels):
    """Labels as a DNS name. A service's own name is one label whatever it
    holds, dots included, cut to the 63 bytes a label can be."""
    out = b""
    for label in labels:
        raw = label.encode("utf-8")[:63].decode("utf-8", "ignore").encode("utf-8")
        if raw:
            out += bytes((len(raw),)) + raw
    return out + b"\0"


def _dns_read_name(packet, at):
    """(labels, where the name ends). ValueError on anything malformed, a
    loop of pointers included."""
    labels, end, jumps = [], None, 0
    while True:
        if at >= len(packet):
            raise ValueError("a name runs past the packet")
        size = packet[at]
        if size & 0xC0 == 0xC0:
            if at + 1 >= len(packet) or jumps >= 16:
                raise ValueError("a bad pointer")
            end = at + 2 if end is None else end
            at = (size & 0x3F) << 8 | packet[at + 1]
            jumps += 1
        elif size & 0xC0:
            raise ValueError("a bad label")
        elif size == 0:
            return tuple(labels), (at + 1 if end is None else end)
        else:
            if at + 1 + size > len(packet) or len(labels) >= 64:
                raise ValueError("a label runs past the packet")
            labels.append(packet[at + 1:at + 1 + size].decode("utf-8", "replace"))
            at += 1 + size


def _dns_questions(packet):
    """(id, [(labels, type, wants a direct answer)], the service names the
    asker already knows) of a query, or None for anything else."""
    import struct
    if len(packet) < 12:
        return None
    ident, flags, asked, known, _, _ = struct.unpack(">6H", packet[:12])
    if flags & 0xF800 or not asked or asked > 64:        # an answer, or no plain query
        return None
    try:
        at, questions, have = 12, [], set()
        for _ in range(asked):
            labels, at = _dns_read_name(packet, at)
            kind, group = struct.unpack(">2H", packet[at:at + 4])
            at += 4
            questions.append((tuple(x.lower() for x in labels), kind, bool(group & 0x8000)))
        for _ in range(min(known, 64)):
            labels, at = _dns_read_name(packet, at)
            kind, _, ttl, size = struct.unpack(">2HIH", packet[at:at + 10])
            at += 10
            if kind == _PTR and ttl >= Announcer.TTL // 2:
                have.add(tuple(x.lower() for x in _dns_read_name(packet, at)[0]))
            at += size
    except (ValueError, struct.error):
        return None
    return ident, questions, have


class Announcer:
    """Answers the network's "who offers this service?" for one service of
    this computer, from a thread of its own. Looks like the Popen of a
    dns-sd to whoever watches it: ``poll()`` is None while it runs and
    ``terminate()`` ends it, taking the announcement back.

    It says what dns-sd is told to say and nothing more: a name, a port and
    the text record. It answers only callers on a private network, so it
    cannot be used to send traffic at somebody else."""

    TTL = 120                # how long a hearer may believe it, in seconds
    REJOIN_SECONDS = 30.0    # a network that went away and came back is asked again

    def __init__(self, name, service, port, texts, address, host=None):
        import threading
        self.address = address or ""
        kind = tuple(service.strip(".").split(".")) + ("local",)
        self._service, self._instance = kind, (name,) + kind
        # A name of its own: the system's mDNS, where there is one, already
        # answers for the computer's. Letters, digits and dashes, as a host
        # name must be.
        plain = "".join(c if c.isalnum() and c.isascii() else "-" for c in host or "")
        self._host = ("%s-tapproval" % (plain.strip("-")[:50] or "computer"), "local")
        self._port, self._texts = int(port), list(texts)
        self._socket = self._open()              # OSError is the caller's to report
        self._stop, self._last_said, self._joined = threading.Event(), {}, False
        self._code = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    # -- what a Popen offers --

    def poll(self):
        return None if self._thread.is_alive() else (self._code or 0)

    def terminate(self):
        self._stop.set()
        self._thread.join(2)

    # -- the records --

    def _record(self, labels, kind, data, ttl, alone=True):
        # The top bit says "only I answer for this name, forget older ones";
        # never for a PTR, which every computer with Tapproval shares.
        import struct
        return (_dns_name(labels) + struct.pack(">2HIH", kind, 0x8001 if alone else 1, ttl, len(data))
                + data)

    def _records(self, ttl):
        import socket
        import struct
        texts = b"".join(bytes((len(raw),)) + raw for raw in
                         (t.encode("utf-8")[:255] for t in self._texts)) or b"\0"
        found = {
            "service": self._record(self._service, _PTR, _dns_name(self._instance), ttl, False),
            "where": self._record(self._instance, _SRV,
                                  struct.pack(">3H", 0, 0, self._port) + _dns_name(self._host), ttl),
            "texts": self._record(self._instance, _TXT, texts, ttl),
        }
        if self.address:
            found["address"] = self._record(self._host, _A, socket.inet_aton(self.address), ttl)
        return found

    def _answer(self, questions, have, ttl=None):
        """The records that answer these questions: the service with all that
        belongs to it, so the watch never has to ask twice."""
        ttl = self.TTL if ttl is None else ttl
        records, out = self._records(ttl), []
        lower = [tuple(x.lower() for x in _dns_read_name(_dns_name(n), 0)[0])
                 for n in (self._service, self._instance, self._host)]
        for labels, kind, _ in questions:
            if labels == lower[0] and kind in (_PTR, _ANY) and lower[1] not in have:
                out += list(records.values())
            elif labels == _META and kind in (_PTR, _ANY):
                out.append(self._record(_META, _PTR, _dns_name(self._service), ttl, False))
            elif labels == lower[1] and kind in (_SRV, _TXT, _ANY):
                out += [records["where"], records["texts"]] + [records[k] for k in ("address",) if k in records]
            elif labels == lower[2] and kind in (_A, _ANY) and "address" in records:
                out.append(records["address"])
        return list(dict.fromkeys(out))

    @staticmethod
    def _packet(records, ident=0, question=b"", asked=0):
        import struct
        return struct.pack(">6H", ident, 0x8400, asked, len(records), 0, 0) + question + b"".join(records)

    # -- the network --

    def _open(self):
        """The shared mDNS port, beside whatever else on this computer
        listens there."""
        import socket
        made = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            made.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                made.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            made.bind(("", MDNS_PORT))
            made.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            made.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            made.settimeout(1.0)
        except OSError:
            made.close()
            raise
        return made

    def _join(self):
        """Listen on the network the computer is on. Asked again every half
        minute: a laptop starts before its Wi-Fi does, and a network that
        comes back has forgotten who was listening."""
        import socket
        on = socket.inet_aton(self.address or "0.0.0.0")
        group = socket.inet_aton(MDNS_GROUP) + on
        try:
            self._socket.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, group)
        except OSError:
            pass
        try:
            self._socket.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
            self._socket.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, on)
            return True
        except OSError:
            return False

    def _send(self, packet, to):
        try:
            self._socket.sendto(packet, to)
            return True
        except OSError:
            return False                         # no network just now

    def _say(self, ttl=None):
        return self._send(self._packet(list(self._records(self.TTL if ttl is None else ttl).values())),
                          (MDNS_GROUP, MDNS_PORT))

    def _heard(self, packet, caller):
        import ipaddress
        import struct
        query = _dns_questions(packet)
        if query is None:
            return
        try:
            if not ipaddress.ip_address(caller[0]).is_private:
                return
        except ValueError:
            return
        ident, questions, have = query
        records = self._answer(questions, have)
        if not records:
            return
        if caller[1] != MDNS_PORT:
            # A simple asker that knows no multicast: its own question back,
            # with an answer it may keep only briefly (RFC 6762, 6.7).
            asked = b"".join(_dns_name(n) + struct.pack(">2H", kind, 1) for n, kind, _ in questions)
            self._send(self._packet(self._answer(questions, have, ttl=10), ident, asked, len(questions)), caller)
            return
        if any(direct for _, _, direct in questions):
            self._send(self._packet(records), caller)
        # To everyone, at most once a second for the same answer.
        key, now = b"".join(records), time.monotonic()
        if now - self._last_said.get(key, -9) >= 1:
            self._last_said = {key: now}
            self._send(self._packet(records), (MDNS_GROUP, MDNS_PORT))

    def _run(self):
        import socket
        joined_at, said = -self.REJOIN_SECONDS, 0
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                if now - joined_at >= (self.REJOIN_SECONDS if self._joined else 2):
                    was, self._joined, joined_at = self._joined, self._join(), now
                    if self._joined and not was:
                        said = 0
                # Said unasked when it starts, twice, as dns-sd does.
                if self._joined and said < 2 and self._say():
                    said += 1
                try:
                    # As large as a packet can be: Windows raises on a longer
                    # one, and any stranger's would end this thread.
                    packet, caller = self._socket.recvfrom(65535)
                except socket.timeout:
                    continue
                except ConnectionResetError:     # Windows: an earlier answer bounced
                    continue
                self._heard(packet, caller)
        except OSError:
            self._code = 1
        finally:
            if self._joined:
                self._say(ttl=0)                 # taken back: gone, not merely silent
            self._socket.close()


def unix_sockets():
    """True where this Python can open a Unix socket. Windows' cannot, so
    a session's inbox is out of reach there and the helper takes the road
    it takes for a closed session. Codex's own socket is reached another
    way there: `windows_unix_stream()`."""
    import socket
    return hasattr(socket, "AF_UNIX")


def windows_unix_stream(path):
    """A connected socket to the Unix socket at *path*, on Windows.

    Windows has Unix sockets (since 10, 1803) and Codex listens on one
    there, but Python cannot name the family. So Windows' own calls open
    and connect it, and Python then takes the ready socket: reading,
    writing, timeouts and closing are its usual ones. Raises OSError, as
    connect() does (helper issue #3, 2026-12-22)."""
    import ctypes
    import socket
    name = os.fsencode(path)        # UTF-8 on Windows, as Codex writes it
    if len(name) > 107:             # sun_path is 108 with its closing zero
        raise OSError("the path to Codex's socket is too long for Windows")
    winsock = ctypes.WinDLL("ws2_32", use_last_error=True)
    winsock.socket.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int)
    winsock.socket.restype = ctypes.c_size_t        # a SOCKET is pointer-sized
    winsock.connect.argtypes = (ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int)
    winsock.closesocket.argtypes = (ctypes.c_size_t,)
    unix, stream = 1, 1             # AF_UNIX, SOCK_STREAM
    handle = winsock.socket(unix, stream, 0)
    if handle == ctypes.c_size_t(-1).value:         # INVALID_SOCKET
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        os.set_handle_inheritable(handle, False)
        address = unix.to_bytes(2, "little") + name.ljust(108, b"\0")
        if winsock.connect(handle, address, len(address)):
            raise ctypes.WinError(ctypes.get_last_error())
        return socket.socket(unix, stream, 0, fileno=handle)
    except BaseException:
        winsock.closesocket(handle)
        raise


# ---- files only their owner may read -----------------------------------------

def _windows_security():
    """advapi32 and kernel32, typed for the calls below."""
    import ctypes
    from ctypes import wintypes
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.POINTER
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    advapi.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, pointer(wintypes.HANDLE))
    advapi.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                           wintypes.DWORD, pointer(wintypes.DWORD))
    advapi.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p, pointer(ctypes.c_void_p))
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, pointer(ctypes.c_void_p), ctypes.c_void_p)
    advapi.GetSecurityDescriptorDacl.argtypes = (
        ctypes.c_void_p, pointer(wintypes.BOOL), pointer(ctypes.c_void_p), pointer(wintypes.BOOL))
    advapi.SetNamedSecurityInfoW.argtypes = (
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p)
    advapi.GetNamedSecurityInfoW.argtypes = (
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, pointer(ctypes.c_void_p))
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = (
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, pointer(ctypes.c_void_p),
        pointer(wintypes.DWORD))
    return ctypes, wintypes, advapi, kernel


_DACL = 0x00000004                  # DACL_SECURITY_INFORMATION
_PROTECTED_DACL = 0x80000000        # PROTECTED_DACL_SECURITY_INFORMATION
_FILE_OBJECT = 1                    # SE_FILE_OBJECT


def _windows_user_sid():
    """This process's user, as an SDDL SID string ("S-1-5-21-…"), or None."""
    ctypes, wintypes, advapi, kernel = _windows_security()
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        return None
    try:
        size = wintypes.DWORD(0)
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))   # TokenUser
        buffer = ctypes.create_string_buffer(max(size.value, 1))
        if not advapi.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            return None
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]     # TOKEN_USER.User.Sid
        text = ctypes.c_void_p()
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return None
        try:
            return ctypes.wstring_at(text)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)


def _windows_set_dacl(path, sddl):
    """Replace ``path``'s access list with the one ``sddl`` spells, cut
    from its parent's. True when Windows took it."""
    ctypes, wintypes, advapi, kernel = _windows_security()
    descriptor = ctypes.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None):
        return False
    try:
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl = ctypes.c_void_p()
        if not advapi.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present),
                                                ctypes.byref(dacl), ctypes.byref(defaulted)):
            return False
        return advapi.SetNamedSecurityInfoW(path, _FILE_OBJECT, _DACL | _PROTECTED_DACL,
                                            None, None, dacl, None) == 0
    finally:
        kernel.LocalFree(descriptor)


def _windows_dacl(path):
    """``path``'s access list in SDDL ("D:P(A;;FA;;;S-1-5-…)"), or None."""
    ctypes, wintypes, advapi, kernel = _windows_security()
    descriptor = ctypes.c_void_p()
    if advapi.GetNamedSecurityInfoW(path, _FILE_OBJECT, _DACL, None, None, None, None,
                                    ctypes.byref(descriptor)) != 0:
        return None
    try:
        text, length = ctypes.c_void_p(), wintypes.DWORD()
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, _DACL, ctypes.byref(text), ctypes.byref(length)):
            return None
        try:
            return ctypes.wstring_at(text)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)


def _windows_sid_spellings(sid):
    """Every way an access list read back may write ``sid``: itself, and
    the alias Windows swaps in for a well-known account ("LA" for the
    built-in Administrator, which is who GitHub's runners are)."""
    ctypes, wintypes, advapi, kernel = _windows_security()
    descriptor = ctypes.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:(A;;FA;;;%s)" % sid, 1, ctypes.byref(descriptor), None):
        return {sid}
    try:
        text, length = ctypes.c_void_p(), wintypes.DWORD()
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, _DACL, ctypes.byref(text), ctypes.byref(length)):
            return {sid}
        try:
            spelled = ctypes.wstring_at(text).rstrip(")").rsplit(";", 1)[-1]
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)
    return {sid, spelled}


def restrict_to_owner(path, folder=False):
    """On Windows, make ``path`` readable by this user alone: nothing
    inherited, one grant (a folder's passes to what is made inside it).
    Its callers already chmod 0600/0700, which is the whole of it on POSIX
    and does nothing for anyone else on Windows. Windows' own calls, no
    process: the hook makes its audit log through here. True when done or
    not needed; never raises."""
    if not native_windows():
        return True
    try:
        sid = _windows_user_sid()
        if not sid:
            return False
        return _windows_set_dacl(str(path), "D:P(A;%s;FA;;;%s)"
                                 % ("OICI" if folder else "", sid))
    except (OSError, AttributeError, ValueError):
        return False


def owner_only(path):
    """True when nobody but this user may read ``path``: mode 0600/0700 on
    POSIX, nothing inherited and every grant this user's on Windows. None
    when it cannot be told."""
    if not native_windows():
        try:
            return os.stat(path).st_mode & 0o077 == 0
        except OSError:
            return None
    import re
    try:
        sid, sddl = _windows_user_sid(), _windows_dacl(str(path))
    except (OSError, AttributeError, ValueError):
        return None
    if not sid or not sddl or not sddl.startswith("D:"):
        return None
    flags = sddl[2:].split("(", 1)[0]
    aces = [ace.split(";") for ace in re.findall(r"\(([^)]*)\)", sddl)]
    grants = [ace for ace in aces if ace and ace[0] == "A"]
    try:
        mine = _windows_sid_spellings(sid)
    except (OSError, AttributeError, ValueError):
        mine = {sid}
    return ("P" in flags and bool(grants)
            and all(len(ace) >= 6 and ace[5] in mine and "ID" not in ace[1] for ace in grants))


# ---- the person at this computer ---------------------------------------------

def has_screen():
    """True where a window can be shown to someone sitting here: always on
    Windows and macOS sessions, and on Linux only with a display."""
    if native_windows() or is_mac():
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _which(name):
    import shutil
    return shutil.which(name)


#: The pairing Popup's style: Yes/No, a warning, No the default, in front.
POPUP_STYLE = 4 + 48 + 256 + 4096
_CREATE_NO_WINDOW = 0x08000000


def no_console():
    """What subprocess needs so a command shows no console window. The
    relay on Windows has none of its own, so every command it ran would
    flash one. Nothing elsewhere."""
    return {"creationflags": _CREATE_NO_WINDOW} if native_windows() else {}


def ask_person(title, text, allow, deny, seconds):
    """Ask whoever sits at this Linux or Windows computer a yes-or-no on its
    screen. (True, how) only when they chose ``allow``; (False, why)
    otherwise: they said no, did not answer within ``seconds``, or there is
    no screen or no way to show one. Fails closed; never raises. macOS asks
    through osascript in the relay, unchanged."""
    import subprocess
    if not has_screen():
        return False, "no screen to ask on"
    try:
        if native_windows():
            # WScript.Shell's Popup is the one built-in dialog that gives up
            # by itself. 4 = Yes and No, 48 = a warning, 256 = No is the
            # default, 4096 = in front of every window; 6 is Yes. Without
            # 4096 it opened behind the others, shown only by a flashing
            # taskbar button (Windows VM check, 2026-12-19). The words go in
            # by the environment, never into the script's text.
            script = ("$s = New-Object -ComObject WScript.Shell; "
                      "exit $s.Popup($env:TAPPROVAL_ASK_TEXT, %d, $env:TAPPROVAL_ASK_TITLE, %d)"
                      % (int(seconds), POPUP_STYLE))
            env = dict(os.environ, TAPPROVAL_ASK_TEXT="%s\n\nYes: %s.  No: %s."
                       % (text, allow, deny), TAPPROVAL_ASK_TITLE=title)
            done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                                   "-Command", script], env=env, capture_output=True,
                                  timeout=seconds + 15,
                                  # The relay has no console, so Windows gave
                                  # PowerShell an empty one beside the dialog.
                                  creationflags=_CREATE_NO_WINDOW)
            if done.returncode == 6:
                return True, "allowed on this computer"
            # The Popup gives up with -1, which Windows hands on unsigned:
            # Python sees 4294967295 (review 2026-12-19).
            return False, ("not answered" if done.returncode in (-1, 0xFFFFFFFF)
                           else "not allowed")
        if _which("zenity"):
            done = subprocess.run(["zenity", "--question", "--title", title, "--text", text,
                                   "--ok-label", allow, "--cancel-label", deny,
                                   "--default-cancel", "--timeout", str(int(seconds))],
                                  capture_output=True, timeout=seconds + 15)
            if done.returncode == 0:
                return True, "allowed on this computer"
            return False, "not answered" if done.returncode == 5 else "not allowed"
        if _which("kdialog"):
            done = subprocess.run(["kdialog", "--title", title, "--yes-label", allow,
                                   "--no-label", deny, "--warningyesno", text],
                                  capture_output=True, timeout=seconds)
            if done.returncode == 0:
                return True, "allowed on this computer"
            return False, "not allowed"
        return False, "no dialog program (zenity or kdialog) to ask with"
    except subprocess.TimeoutExpired:
        return False, "not answered"
    except (OSError, subprocess.SubprocessError) as error:
        return False, str(error)


# ---- signing in at login -----------------------------------------------------

#: The login file's name on Windows and on Linux. Windows lists the first
#: under Startup apps by exactly this name, so it is the product's name,
#: not the name of a part.
LOGIN_FILE_NAMES = ("Tapproval Base.cmd", "tapproval-base.desktop")
#: What the same files were called until 2026-11: "relay" is our word for a
#: part, and nobody at the computer knows it. An install takes these away.
OLD_LOGIN_FILE_NAMES = ("Tapproval relay.cmd", "tapproval-relay.desktop")


def login_file_path():
    """Where a file that wakes the relay at every login lives, on hosts
    that have no launchd: XDG autostart on Linux, the Startup folder on
    Windows (neither needs an administrator). None on macOS, whose login
    job is launchd's."""
    if is_mac():
        return None
    if is_windows():
        base = os.environ.get("APPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Roaming")
        return os.path.join(base, "Microsoft", "Windows", "Start Menu", "Programs",
                            "Startup", LOGIN_FILE_NAMES[0])
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    return os.path.join(base, "autostart", LOGIN_FILE_NAMES[1])


def old_login_file_paths(beside):
    """The login files an earlier helper wrote under their old names, in the
    folder of ``beside`` (today's login file). Empty on macOS."""
    if is_mac() or not beside:
        return []
    folder = os.path.dirname(beside)
    return [os.path.join(folder, name) for name in OLD_LOGIN_FILE_NAMES
            if os.path.basename(beside) != name]


def quiet_python(python):
    """On Windows, ``pythonw.exe`` beside ``python`` when it is there: the
    same Python with no console window. Elsewhere, or with none beside it,
    ``python`` as it is.

    Every relay is started with it, from the installer, a session or the
    login file alike. Windows Firewall asks once per program, and the
    installer's relay ran under python.exe while the login file's ran under
    pythonw.exe, so the question came back after the first restart (Windows
    VM check, 2026-12-19)."""
    if not is_windows():
        return python
    quiet = os.path.join(os.path.dirname(python), "pythonw.exe")
    return quiet if os.path.exists(quiet) else python


def batch_path(path):
    """``path`` as it stands between double quotes in a Windows batch file.

    cmd reads such a file in the computer's old code page, where the UTF-8
    of "ø" is two other letters: with C:\\Users\\Søren written out, the
    login file started nothing (2026-12-25 review). So the home folder is
    left for Windows to fill in, which it does whatever the letters. A
    folder outside it with such letters would still be misread.
    %name% is a variable there and a lone % is dropped: one that is part
    of the path is written twice."""
    home = os.path.expanduser("~").rstrip("\\/")
    under = path[len(home):]
    if home and path[:len(home)].lower() == home.lower() and under[:1] in ("\\", "/"):
        return "%USERPROFILE%" + under.replace("%", "%%")
    return path.replace("%", "%%")


def login_file_text(python, relay):
    """The login file's contents, running ``relay --ensure`` once: it starts
    the relay if none answers and exits, as the Mac's job does."""
    if is_windows():
        python = quiet_python(python)            # no console window at login
        return '@echo off\r\nstart "" "%s" "%s" --ensure\r\n' % (
            batch_path(python), batch_path(relay))
    def quoted(word):
        # The Desktop Entry spec's quoting: double quotes, with \\ \" \` \$,
        # and %% for a percent sign (%f, %u and the rest are field codes).
        for char in '\\"`$':
            word = word.replace(char, "\\" + char)
        return '"%s"' % word.replace("%", "%%")
    return ("[Desktop Entry]\nType=Application\nName=Tapproval\n"
            "Comment=Lets your watch reach this computer after a restart\n"
            "Exec=%s %s --ensure\nTerminal=false\nNoDisplay=true\n"
            "X-GNOME-Autostart-enabled=true\n" % (quoted(python), quoted(relay)))


# ---- a terminal window -------------------------------------------------------

def powershell_literal(text):
    """``text`` as a PowerShell single-quoted string. PowerShell also closes
    such a string on the typographic single quotes, so each is doubled."""
    text = str(text)
    for quote in "'‘’‚‛":
        text = text.replace(quote, quote * 2)
    return "'%s'" % text


def windows_argument(text):
    """``text`` as one word of a Windows command line, which the program's
    C runtime reads back whole (`split_command_line`): a word with white
    space or a quote in it, or none at all, goes inside quotes, a quote in
    it is written \\", and the backslashes before a quote, its closing one
    included, are doubled. Any other word is written as it is."""
    text = str(text)
    if text and not any(char == '"' or char.isspace() for char in text):
        return text
    out, backslashes = ['"'], 0
    for char in text:
        if char == "\\":
            backslashes += 1
            continue
        if char == '"':
            out.append("\\" * (2 * backslashes + 1) + '"')
        else:
            out.append("\\" * backslashes + char)
        backslashes = 0
    out.append("\\" * (2 * backslashes) + '"')
    return "".join(out)


def windows_command_line(words):
    """``words`` as the arguments part of a Windows command line, each one
    read back whole by the program (`windows_argument`)."""
    return " ".join(windows_argument(word) for word in words)


def powershell_call(words):
    """PowerShell that runs the program ``words[0]`` in the current
    location with the rest as its arguments, each reaching the program
    exactly as it is here, and waits for it.

    The program is not called with `&`, because PowerShell then rebuilds
    its command line itself, and Windows PowerShell 5.1 does it wrongly:
    it counts every " in a word, a backslashed one too, and wraps the
    word in one more pair of quotes when a space follows an even number
    of them, escaping nothing (PowerShell issue #1995). The program reads
    that extra pair as an empty word's quotes, and the words break apart.
    `{"outputStyle": "Concise"}` came out as `{outputStyle: Concise}`, and
    on GitHub's windows-latest (2026-12-04) the sentence
    `say "hi" to … "C:\\a b\\" …` arrived as eleven words. PowerShell 7.3
    re-quotes differently again, unless told 'Legacy'.

    So the whole command line is written here once
    (`windows_command_line`, the program's own reading) and handed to
    Windows through `ProcessStartInfo.Arguments`, which no PowerShell
    re-quotes: a string goes to the process as it is. The program starts
    in PowerShell's location (`&` does that by itself; a .NET start would
    otherwise use the folder PowerShell was started in) and shares its
    window, as with `&`."""
    return ("$start = New-Object System.Diagnostics.ProcessStartInfo; "
            "$start.FileName = %s; $start.Arguments = %s; "
            "$start.UseShellExecute = $false; "
            "$start.WorkingDirectory = $PWD.ProviderPath; "
            "[System.Diagnostics.Process]::Start($start).WaitForExit()") % (
        powershell_literal(words[0]),
        powershell_literal(windows_command_line(words[1:])))


_TERMINALS = (                              # (program, what goes before the command)
    ("gnome-terminal", ["--"]),
    ("konsole", ["-e"]),
    ("xfce4-terminal", ["-x"]),
    ("kitty", []),
    ("alacritty", ["-e"]),
    # Debian's alternative last but one: its -e takes one word on some
    # terminals, and the named ones above are asked for by their own rule.
    ("x-terminal-emulator", ["-e"]),
    ("xterm", ["-e"]),
)


def open_terminal(posix_script, powershell_script):
    """Open a new terminal window running one script, as someone at this
    Linux or Windows computer would: ``posix_script`` in bash on Linux,
    ``powershell_script`` in PowerShell on Windows. (True, "") once the
    window was asked for, (False, why) otherwise. Never raises."""
    import base64
    import subprocess
    if not has_screen():
        return False, "no screen to open a terminal on"
    try:
        if native_windows():
            # Encoded, so no quoting layer between here and PowerShell can
            # read the wearer's words as anything but the script's own.
            encoded = base64.b64encode(powershell_script.encode("utf-16-le")).decode("ascii")
            subprocess.Popen(["powershell.exe", "-NoExit", "-NoProfile",
                              "-EncodedCommand", encoded],
                             creationflags=0x00000010,          # CREATE_NEW_CONSOLE
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
            return True, ""
        for program, before in _TERMINALS:
            found = _which(program)
            if found:
                popen_detached([found] + before + ["bash", "-c", posix_script],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
                return True, ""
        return False, "no terminal program found"
    except (OSError, subprocess.SubprocessError) as error:
        return False, str(error)


def cloudflared_install():
    """How this host's people install cloudflared, as words to show them."""
    if is_mac():
        return "brew install cloudflared"
    if is_windows():
        return "winget install --id Cloudflare.cloudflared"
    return "your package manager (the package is cloudflared)"


def scratch_roots(roots):
    """The folders whose contents are scratch, never projects: ``roots``,
    and on Windows its temp folder, which is not under /tmp."""
    if not native_windows():
        return tuple(roots)
    import tempfile
    return tuple(roots) + (tempfile.gettempdir(),)


# ---- hook streams ------------------------------------------------------------

def read_stdin_text():
    """The hook's whole stdin, as UTF-8 whatever the console's code page:
    Claude Code writes JSON in UTF-8, and Windows' locale encoding turned
    any non-ASCII prompt into mojibake or a decode error."""
    data = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read()
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data
