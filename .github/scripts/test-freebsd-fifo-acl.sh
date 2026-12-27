#!/usr/bin/env bash
set -euo pipefail

work_dir=$(mktemp -d /tmp/swys-fifo.XXXXXXXX)
mount_dir=$work_dir/ufs
unit=''

cleanup() {
  trap '' HUP INT TERM
  if [[ $unit =~ ^[0-9]+$ ]]; then
    # A signal can arrive after mount succeeds but before the next shell command.
    local mounted_device
    mounted_device=$(mount -p | awk -v dir="$mount_dir" '$2 == dir { print $1 }')
    if [[ -n $mounted_device ]]; then
      if [[ $mounted_device != "/dev/md$unit" ]]; then
        printf 'Unexpected device %s mounted on %s\n' "$mounted_device" "$mount_dir" >&2
        exit 1
      fi
      sudo umount "$mount_dir"
    fi
    sudo mdconfig -d -u "$unit"
  fi
  rm -f "$work_dir/securefile.test" "$work_dir/config.test" "$work_dir/results"
  if [[ -d $mount_dir ]]; then rmdir "$mount_dir"; fi
  rmdir "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir "$mount_dir"
CGO_ENABLED=1 go test -race -c -o "$work_dir/securefile.test" ./internal/securefile
CGO_ENABLED=1 go test -race -c -o "$work_dir/config.test" ./internal/config
# Let mdconfig report its allocated unit before the parent handles cancellation.
unit=$(
  trap '' HUP INT TERM
  exec sudo mdconfig -a -t malloc -s 32m -n
)
if [[ ! $unit =~ ^[0-9]+$ ]]; then
  echo 'mdconfig did not return a numeric unit' >&2
  exit 1
fi
sudo newfs -U "/dev/md$unit"
sudo mount -t ufs -o nfsv4acls "/dev/md$unit" "$mount_dir"
fixture=$mount_dir/test
sudo install -d -o "$(id -u)" -g "$(id -g)" -m 700 "$fixture"
acl_support=$(getconf ACL_NFS4 "$fixture")
printf 'ACL_NFS4=%s\n' "$acl_support"
if [[ $acl_support != 1 ]]; then
  echo 'UFS fixture requires NFSv4 ACL support' >&2
  exit 1
fi

run_acl_test() {
  local package=$1 test_name=$2
  TMPDIR="$fixture" "$work_dir/$package.test" -test.v -test.run "^${test_name}$" | tee "$work_dir/results"
  # A skipped test or empty selection also exits successfully.
  if ! grep -q "^--- PASS: $test_name (" "$work_dir/results"; then
    printf 'Missing PASS for %s on the NFSv4 ACL filesystem\n' "$test_name" >&2
    exit 1
  fi
}
run_acl_test securefile TestFreeBSDFIFOAccessOnNFSv4ACLFilesystem
run_acl_test config TestFreeBSDConfigurationACLConflict
# The mounted volume uses soft updates, so this cannot skip as it may on the VM's own disk.
run_acl_test config TestUpdateAfterUFSLinkCleanup
