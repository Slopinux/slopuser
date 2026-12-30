"""Exercise logout, shell death and a PID 1 restart of the serial getty."""
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time


def exercise(vm):
    pending = b""

    def expect(marker, timeout=90):
        nonlocal pending
        deadline = time.monotonic() + timeout
        while marker not in pending:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([vm.stdout], [], [], left)[0]:
                raise RuntimeError(f"waiting for {marker!r}: {pending[-2000:]!r}")
            data = os.read(vm.stdout.fileno(), 4096)
            if not data:
                raise RuntimeError(f"VM exited: {pending[-2000:]!r}")
            pending += data
            if b"logout-test: FAIL" in pending or b"test did not stop, sending SIGKILL" in pending:
                raise RuntimeError(f"first cleanup check failed: {pending[-2000:]!r}")
        before, pending = pending.split(marker, 1)
        return before

    def send(line):
        vm.stdin.write(line + b"\r")
        vm.stdin.flush()

    def login():
        expect(b"login (ttyS0): ")
        send(b"alice")
        expect(b"Password: ")
        send(b"test-password")
        expect(b"slopsh$ ")

    login()
    for number, end in enumerate((b"logout", b"/bin/kill -9 $$"), 1):
        send(b"slopuser-auth-test detach >detached")
        expect(b"slopsh$ ")
        send(b"sleep 300 &")
        expect(b"slopsh$ ")
        send(b"echo $! >background")
        expect(b"slopsh$ ")
        send(end)
        expect(f"session {number} cleared".encode())
        login()
        for path in (b"detached", b"nested0", b"background"):
            send(b"p=$(cat " + path + b'); [ -n "$p" ] && [ ! -d "/proc/$p" ] && echo gone:$p')
            expect(b"\ngone:")
            expect(b"slopsh$ ")
        print(f"logout: PASS after {end.decode()}")
    send(b"sleep 300 &")
    expect(b"slopsh$ ")
    send(b"echo $! >background; slopuser-auth-test chain >detached && touch restart")
    expect(b"slopinit: stopping test (pid ")
    expect(b"session 3 cleared")
    login()
    print("logout: PASS after service restart with 64 nested children")
    # A normal foreground job must still stop and return to the shell.
    send(b"slopuser-auth-test foreground")
    expect(b"\nforeground-ready\r\n")
    vm.stdin.write(b"\x1a")
    vm.stdin.flush()
    expect(b"Stopped (SIGTSTP)", 15)
    expect(b"slopsh$ ", 15)
    send(b"fg")
    send(b"x")
    expect(b"still-running\r\n", 15)
    vm.stdin.write(b"\x03")
    vm.stdin.flush()
    expect(b"slopsh$ ", 15)
    print("logout: PASS after Ctrl+Z, fg and Ctrl+C in a regular job")
    # These children share the shell's process group. There is no separate
    # job for fg to resume while the shell waits for the child.
    for cmd in (b'echo "$(slopuser-auth-test foreground)"', b"set +m; slopuser-auth-test foreground"):
        send(cmd)
        expect(b"\nforeground-ready\r\n", 15)
        send(b"\x1ax")
        expect(b"still-running\r\n", 15)
        vm.stdin.write(b"\x03")
        vm.stdin.flush()
        expect(b"slopsh$ ", 15)
        print(f"logout: PASS after Ctrl+Z during {cmd.decode()}")
    send(b"set -m")
    expect(b"slopsh$ ", 15)
    # With exec there is no shell to resume a stopped foreground program.
    send(b"exec slopuser-auth-test foreground")
    expect(b"\nforeground-ready\r\n")
    send(b"\x1ax")
    expect(b"still-running\r\n", 15)
    vm.stdin.write(b"\x03")
    vm.stdin.flush()
    expect(b"slopinit: test exited (status ")
    # Ended by itself with 128 + SIGINT. slopinit 0.1.1 and older print the value of waitpid.
    status = expect(b")")
    if status not in (b"130", b"33280"):
        raise RuntimeError(f"the session ended with status {status!r}")
    expect(b"login (ttyS0): ")
    print("logout: PASS after Ctrl+Z and Ctrl+C in an exec replacement")


def main():
    build, kernel = sys.argv[1:]
    accel = subprocess.check_output(["sdk/qemu-accel.sh"], text=True).split()[0]
    with tempfile.TemporaryDirectory(dir=build) as temp:
        tree = Path(temp, "tree")
        units = tree / "etc/slop/services/available"
        units.mkdir(parents=True)
        (tree / "bin").mkdir()
        for name in ("getty", "login", "slopuser", "slopuser-auth-test"):
            shutil.copy(Path(build, "bin", name), tree / "bin")
        (units / "test.conf").write_text("""exec = /bin/slopsh
arg = /setup
type = simple
restart = always
restart_delay = 0
stop_timeout = 1
after = logger
console = interactive
tty = ttyS0
""")
        (tree / "setup").write_text("""set -eu
if [ -f /run/checking ]; then
    echo "logout-test: FAIL: previous setup did not finish"
    exit 1
fi
echo checking >/run/checking
# While a program has the console, slopinit 0.1.2 and newer write only into the journal how it ended.
journal=/var/log/slop/journal.log
until strings "$journal" | grep -q -F "slopinit: started test (pid $$)"; do sleep 1; done
for line in 'slopinit: test did not stop' 'slopinit: stopping test' 'slopinit: test exited'; do
    strings "$journal" | grep -F "$line" | tail -n 1
done
if [ ! -f /etc/shadow ]; then
    echo 'root:!:20000:0:99999:7:::' >/etc/shadow
    chmod 600 /etc/shadow
    mkdir /home
    slopuser add alice
    printf 'test-password\\ntest-password\\n' | slopuser passwd alice
    round=1
else
    round=1
    if [ -f /run/arm2 ]; then round=2; fi
    if [ -f /run/restarting ]; then round=3; fi
    count=0
    for job in /home/alice/detached /home/alice/nested* /home/alice/background; do
        pid=$(cat "$job")
        if [ -z "$pid" ] || [ -d "/proc/$pid" ]; then
            echo "logout-test: FAIL: pid=$pid at first check"
            exit 1
        fi
        count=$((count + 1))
    done
    if [ "$round" = 3 ]; then
        [ "$count" = 66 ] || exit 1
    else
        [ "$count" = 3 ] || exit 1
        until [ -f /run/done$round ]; do sleep 1; done
    fi
    echo "session $round cleared"
    round=$((round + 1))
fi
if [ "$round" -le 2 ]; then
    echo arm >/run/arm$round
    until [ -f /run/ready$round ]; do sleep 1; done
fi
rm /run/checking
if [ "$round" = 1 ]; then exec /bin/slopuser-auth-test ignore-child; fi
exec /bin/getty ttyS0
""")
        # The SDK result service normally powers off when the test service exits.
        (units / "result.conf").write_text(
            "exec = /bin/slopsh\narg = /watch\ntype = simple\nrestart = no\n")
        (tree / "watch").write_text("""set -eu
slopuser-auth-test watch-tty
until [ -f /home/alice/restart ]; do sleep 1; done
touch /run/restarting
exec /bin/slopctl restart test
""")
        overlay = Path(temp, "serial.cpio")
        subprocess.run([sys.executable, "sdk/mkcpio.py", tree, overlay], check=True)
        image = Path(temp, "serial.img")
        image.write_bytes(Path("sdk/image/base.cpio").read_bytes() + overlay.read_bytes())
        with subprocess.Popen(["qemu-system-x86_64", "-accel", accel, "-m", "256M",
                               "-display", "none", "-serial", "stdio", "-monitor", "none",
                               "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", image,
                               "-append", "console=ttyS0 panic=1"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as vm:
            try:
                exercise(vm)
            finally:
                vm.kill()


if __name__ == "__main__":
    main()
