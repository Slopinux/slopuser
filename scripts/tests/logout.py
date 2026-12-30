"""Boot the SDK's PID 1 with a real serial getty; check two successive logouts."""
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

    def expect(marker):
        nonlocal pending
        deadline = time.monotonic() + 90
        while marker not in pending:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([vm.stdout], [], [], left)[0]:
                raise RuntimeError(f"waiting for {marker!r}: {pending[-2000:]!r}")
            data = os.read(vm.stdout.fileno(), 4096)
            if not data:
                raise RuntimeError(f"VM exited: {pending[-2000:]!r}")
            pending += data
            if b"logout-test: FAIL" in pending:
                raise RuntimeError(f"first cleanup check failed: {pending[-2000:]!r}")
        pending = pending.split(marker, 1)[1]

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
        for path in (b"detached", b"nested", b"background"):
            send(b"p=$(cat " + path + b'); [ -n "$p" ] && [ ! -d "/proc/$p" ] && echo gone:$p')
            expect(b"\ngone:")
            expect(b"slopsh$ ")
        print(f"logout: PASS after {end.decode()}")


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
    for job in detached nested background; do
        pid=$(cat /home/alice/$job)
        if [ -z "$pid" ] || [ -d "/proc/$pid" ]; then
            echo "logout-test: FAIL: $job pid=$pid at first check"
            exit 1
        fi
    done
    until [ -f /run/done$round ]; do sleep 1; done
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
            "exec = /bin/slopuser-auth-test\narg = watch-tty\ntype = simple\nrestart = no\n")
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
