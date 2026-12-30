# Boot test of slopuser: the SDK's test image runs it as root in a booted Slopinux (D-240). It has what
# the host suites may not do: the released programs work on the real /etc as root, a user logs in, and
# passwd is set-user-ID root. The console login itself, with getty, is tested in Slopinux/slopinux.
set -eu

fail() {
    echo "boot.sl: $*"
    exit 1
}

contains() {
    case "$2" in
        *"$3"*) ;;
        *) fail "$1 does not say '$3': $2" ;;
    esac
}

# is FILE MODE UID GID: a file, or a directory, with exactly these.
is() {
    said=$(stat "$1") || fail "there is no $1"
    contains "stat $1" "$said" "Mode: ($2)"
    contains "stat $1" "$said" "Uid: $3 Gid: $4
"
}

# checked NAME PASSWORD STATUS ANSWER: login-verify ends with STATUS and answers ANSWER, in hexadecimal.
checked() {
    status=0
    printf '%s\000%s\000' "$1" "$2" | login-verify >/tmp/answer || status=$?
    answer=$(xxd -p /tmp/answer)
    [ "$status:$answer" = "$3:$4" ] || fail "login-verify for $1 with '$2': status $status, answer '$answer'"
}

accepted=e8030000e8030000
refused=0000000000000000

# The image has no shadow file. Without one, nobody may log in and nothing may be added.
if slopuser add alice; then
    fail "slopuser added a user without a shadow file"
fi
echo 'root:!:20000:0:99999:7:::' >/etc/shadow
mkdir /home

# Nothing is done with a shadow file that others can read (D-076).
chmod 644 /etc/shadow
if slopuser check; then
    fail "slopuser check accepts a shadow file that everybody can read"
fi
chmod 600 /etc/shadow
slopuser check

# A new user has a home of its own and no password.
contains "slopuser add" "$(slopuser add alice)" "added alice (uid 1000, gid 1000)"
is /etc/passwd 0644 0 0
is /etc/group 0644 0 0
is /etc/shadow 0600 0 0
is /home/alice 0700 1000 1000
contains "a new user" "$(cat /etc/shadow)" "
alice:!:"
checked alice "" 1 "$refused"

printf 'first secret\nfirst secret\n' | slopuser passwd alice
is /etc/shadow 0600 0 0
if grep -q -F 'first secret' /etc/shadow; then
    fail "the password is in /etc/shadow"
fi
checked alice "first secret" 0 "$accepted"
checked alice "wrong secret" 1 "$refused"
checked nobody-here "first secret" 1 "$refused"

# The modes and the owner of an image (D-048). The user may do only what they allow.
is /bin/passwd 0755 0 0
chmod 4755 /bin/passwd
cat >/tmp/session.sl <<'END'
id
pwd
echo "HOME=$HOME USER=$USER"
while read -r word processes soft hard unit; do
    [ "$processes" != processes ] || echo "processes: $soft $hard"
done </proc/self/limits
cat /etc/shadow || echo "shadow: refused"
slopuser lock root || echo "slopuser: status $?"
echo "login-verify: $(printf 'alice\000first secret\000' | login-verify | wc -c) bytes"
printf 'first secret\nx\nx\n' | passwd root || echo "passwd root: status $?"
printf 'wrong secret\nsecond secret\nsecond secret\n' | passwd || echo "passwd, wrong: status $?"
printf 'first secret\nsecond secret\nsecond secret\n' | passwd && echo "passwd: changed"
sleep 120 </dev/null >/dev/null 2>&1 &
echo "$!" > /home/alice/background
slopuser-auth-test detach >/home/alice/detached 2>/dev/null
END
if said=$({ echo "wrong secret"; cat /tmp/session.sl; } | login alice 2>&1); then
    fail "login accepts a wrong password: $said"
fi
contains login "$said" "Login incorrect"
said=$({ echo "first secret"; cat /tmp/session.sl; } | login alice 2>&1) || fail "the session: $said"
contains session "$said" "uid=1000(alice) gid=1000(alice)"
contains session "$said" "/home/alice
HOME=/home/alice USER=alice"
contains session "$said" "processes: 256 256
"
contains session "$said" "shadow: refused"
contains session "$said" "slopuser: must be run as root
slopuser: status 1"
contains session "$said" "login-verify: only a login program running as root can use this"
contains session "$said" "login-verify: 0 bytes"
contains session "$said" "only root may change another user's password"
contains session "$said" "passwd root: status 1"
contains session "$said" "passwd: authentication failure
passwd, wrong: status 1"
contains session "$said" "passwd: changed"
background=$(cat /home/alice/background)
[ -n "$background" ] || fail "missing background pid"
[ ! -d "/proc/$background" ] || fail "background process survived logout"
detached=$(cat /home/alice/detached)
[ -n "$detached" ] || fail "missing detached pid"
[ ! -d "/proc/$detached" ] || fail "detached process survived logout"
nested=$(cat /home/alice/nested0)
[ -n "$nested" ] || fail "missing nested pid"
[ ! -d "/proc/$nested" ] || fail "detached process's child survived logout"
is /etc/shadow 0600 0 0
is /etc/.slopuser.attempts 0600 0 0
contains "root's entry" "$(cat /etc/shadow)" "root:!:20000:"
checked alice "first secret" 1 "$refused"
checked alice "second secret" 0 "$accepted"

# A locked user is refused with the right password.
slopuser lock alice
checked alice "second secret" 1 "$refused"
slopuser unlock alice
checked alice "second secret" 0 "$accepted"

# On something that is no terminal, getty does nothing.
status=0
said=$(getty </dev/null 2>&1) || status=$?
[ "$status" = 1 ] || fail "getty without a terminal: status $status"
contains getty "$said" "getty: stdin is not a terminal"

# The user's group is deleted by itself.
slopuser del alice
slopuser groupdel alice
for file in passwd group shadow; do
    if grep -q -F 'alice:' "/etc/$file"; then
        fail "alice is still in /etc/$file"
    fi
done
checked alice "second secret" 1 "$refused"
# Alice's directory is still there. The next user must not get her ID and with it the directory (#586).
contains "slopuser add" "$(slopuser add bob)" "added bob (uid 1001, gid 1001)"
is /home/alice 0700 1000 1000
is /home/bob 0700 1001 1001
is /etc/.slopuser.ids 0600 0 0
# Nor does a new user of the same name get it (#595). Root can still give it back.
echo "old secret" >/home/alice/letter
if said=$(slopuser add alice 2>&1); then
    fail "a new alice got the home directory of the deleted one: $said"
fi
contains "slopuser add" "$said" "/home/alice belongs to user 1000, not to the new user 1002"
is /home/alice 0700 1000 1000
if grep -q -F 'alice:' /etc/passwd; then
    fail "the refused alice is in /etc/passwd"
fi
contains "slopuser add" "$(slopuser add alice 1000 1000)" "added alice (uid 1000, gid 1000)"
is /home/alice 0700 1000 1000
contains "the letter" "$(cat /home/alice/letter)" "old secret"
# What an add that was killed early leaves behind is no obstacle: an empty directory of root.
mkdir /home/carol
contains "slopuser add" "$(slopuser add carol)" "added carol (uid 1002, gid 1002)"
is /home/carol 0755 1002 1002

# After del without groupdel the message names the group.
contains "slopuser add" "$(slopuser add dora)" "added dora (uid 1003, gid 1003)"
echo "dora's secret" >/home/dora/letter
slopuser del dora
if said=$(slopuser add dora 2>&1); then
    fail "a new dora was added beside the old group: $said"
fi
contains "slopuser add" "$said" "there is already a group dora with the ID 1003; delete it with slopuser groupdel dora and move /home/dora away, or keep both with slopuser add dora 1003 1003"
slopuser groupdel dora
# An account that slopuser 0.1.0 deleted is not in the record. Then the new user gets the old ID, but not the
# old directory.
rm /etc/.slopuser.ids
if said=$(slopuser add dora 2>&1); then
    fail "a new dora with the old ID got the home directory of the deleted one: $said"
fi
contains "slopuser add" "$said" "/home/dora belongs to user 1003 already and is not empty; move it away, or give it back with its own IDs: slopuser add dora 1003 1003"
if grep -q -F 'dora:' /etc/passwd; then
    fail "the refused dora is in /etc/passwd"
fi
is /home/dora 0700 1003 1003
contains "slopuser add" "$(slopuser add dora 1003 1003)" "added dora (uid 1003, gid 1003)"
contains "dora's letter" "$(cat /home/dora/letter)" "dora's secret"
# A directory that root has filled: the two commands of the message work.
mkdir /home/erin
echo "welcome" >/home/erin/hello
if said=$(slopuser add erin 2>&1); then
    fail "erin got a directory of root with files: $said"
fi
contains "slopuser add" "$said" "chown 1004:1004 /home/erin, then slopuser add erin 1004 1004"
is /home/erin 0755 0 0
chown 1004:1004 /home/erin
contains "slopuser add" "$(slopuser add erin 1004 1004)" "added erin (uid 1004, gid 1004)"
is /home/erin 0755 1004 1004

# After del without groupdel another user got the ID. No user ID fits the old directory, so none is proposed.
contains "slopuser add" "$(slopuser add gina)" "added gina (uid 1005, gid 1005)"
echo "gina's secret" >/home/gina/letter
slopuser del gina
contains "slopuser add" "$(slopuser add hugo 1005 1006)" "added hugo (uid 1005, gid 1006)"
before=$(cat /etc/passwd /etc/group /etc/shadow)
if said=$(slopuser add gina 2>&1); then
    fail "gina was added beside the old group: $said"
fi
contains "slopuser add" "$said" "there is already a group gina with the ID 1005; delete it with slopuser groupdel gina and move /home/gina away"
case $said in
    *"slopuser add"*) fail "a command that cannot work is proposed: $said" ;;
esac
[ "$(cat /etc/passwd /etc/group /etc/shadow)" = "$before" ] || fail "a refused add changed the accounts"
is /home/gina 0700 1005 1005
contains "gina's letter" "$(cat /home/gina/letter)" "gina's secret"
slopuser groupdel gina
mv /home/gina /home/gina.old
contains "slopuser add" "$(slopuser add gina)" "added gina (uid 1006, gid 1007)"
is /home/gina 0700 1006 1007

# The limit is for ordinary users only: root keeps that of the kernel (slopuser-004).
printf 'long enough\nlong enough\n' | slopuser passwd root
said=$({ echo "long enough"; echo "grep -F 'Max processes' /proc/self/limits"; } | login root 2>&1)
[ "$said" != "" ] || fail "root's session says nothing"
contains "root's session" "$said" "$(grep -F 'Max processes' /proc/self/limits)"
case "$said" in
    *" 256 "*) fail "root has the limit of the users: $said" ;;
esac

# A record of used IDs that others could write is not believed, and the message says when it may go.
slopuser groupadd staff
slopuser groupdel staff
is /etc/.slopuser.ids 0600 0 0
advice="/etc/.slopuser.ids: not safe: it must belong to root, be writable only by root and have one link; remove it if no files of deleted users and groups are left"
chmod 666 /etc/.slopuser.ids
if said=$(slopuser add frank 2>&1); then
    fail "slopuser believes a record that everybody can write: $said"
fi
contains "slopuser add" "$said" "$advice"
chmod 600 /etc/.slopuser.ids
chown 1000:1000 /etc/.slopuser.ids
if said=$(slopuser check 2>&1); then
    fail "slopuser check accepts a record that belongs to a user: $said"
fi
contains "slopuser check" "$said" "$advice"
chown 0:0 /etc/.slopuser.ids
slopuser check
for file in /etc/*.tmp* /etc/.slopuser.intent*; do
    [ ! -e "$file" ] || fail "$file is left"
done
