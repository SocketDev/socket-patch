set -e
cd "$1"
mkdir -p unreadable/root/ok unreadable/root/locked/inner unreadable/root/noexec/inner unreadable/root/noread/inner
echo x > unreadable/root/ok/f; echo x > unreadable/root/locked/inner/f; echo x > unreadable/root/noexec/f; echo x > unreadable/root/noread/f; echo x > unreadable/root/noread/inner/g
echo x > unreadable/root/secret.txt; chmod 000 unreadable/root/secret.txt
chmod 000 unreadable/root/locked; chmod 600 unreadable/root/noexec; chmod 300 unreadable/root/noread
mkdir -p root_unreadable/root/a; echo x > root_unreadable/root/a/f; chmod 000 root_unreadable/root
mkdir -p root_noexec/root/a; echo x > root_noexec/root/a/f; chmod 600 root_noexec/root
mkdir -p parent_noexec/p/root/a; echo x > parent_noexec/p/root/a/f; echo p/root > parent_noexec/ROOT; mkdir parent_noexec/root; chmod 000 parent_noexec/p
mkdir -p link_to_locked/root link_to_locked/t/in; echo x > link_to_locked/t/in/f; ln -s ../t link_to_locked/root/l; chmod 000 link_to_locked/t
