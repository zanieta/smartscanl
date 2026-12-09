#!/bin/bash
# Ubuntu-only. Two clean, private guests; no host filesystem sharing or incoming port forwards.
set -euo pipefail
umask 077
[[ $# -ge 2 && $# -le 4 && $(id -u) != 0 ]] || { echo "Usage (unprivileged): bash $0 VERIFIED_IMAGE_DIR CANDIDATE_COMMIT [fresh|upgrade|both] [rc9|rc10]" >&2; exit 2; }
case ${3:-both} in
    fresh|upgrade) modes=("$3");;
    both) modes=(fresh upgrade);;
    *) echo "Unknown rehearsal mode" >&2; exit 2;;
esac
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
candidate=$(git -C "$repo" rev-parse --verify --end-of-options "$2^{commit}")
case ${4:-rc10} in
    rc9) previous=c6088a62c3a5ee781eb90954446341def410c381; baseline=2026.10.20-rc9;;
    rc10) previous=b762e1fb1732e4d8d5d257c816874188a4a1a9f1; baseline=2026.11.29-rc10;;
    rc11) previous=61c0928f2c61eccd7ad28a4771bfbe0f9f0c4235; baseline=2026.12.01-rc11;;
    *) echo "Unknown upgrade baseline" >&2; exit 2;;
esac
[[ $(git -C "$repo" show "$previous:VERSION") == "$baseline" ]]
image_dir=$(realpath -e -- "$1")
image=noble-server-cloudimg-amd64.img
(
    cd "$image_dir"
    gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
    grep -E '^[0-9a-f]{64} [ *]noble-server-cloudimg-amd64\.img$' SHA256SUMS | sha256sum --strict --check
)
work=$(mktemp -d "${TMPDIR:-/tmp}/security360-acceptance.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/seed"
if [[ -n ${QA_BROWSER_BUNDLE:-} ]]; then
    # Trusted, operator-prepared test tools, never part of the candidate archive.
    install -m 0600 "$QA_BROWSER_BUNDLE" "$work/seed/browser-qa.tgz"
fi
git -C "$repo" archive --format=tar.gz --output="$work/seed/candidate.tgz" "$candidate"
git -C "$repo" archive --format=tar.gz --output="$work/seed/previous.tgz" "$previous"
cp "$(dirname "$0")/ubuntu_vm_guest.sh" "$work/seed/guest.sh"
cd "$work"
sha256sum seed/candidate.tgz
for mode in "${modes[@]}"; do
    printf 'instance-id: %s-%s\nlocal-hostname: security360-qa-%s\n' "$(basename "$work")" "$mode" "$mode" >seed/meta-data
    printf '%s\n' '#cloud-config' 'ssh_pwauth: false' 'disable_root: true' 'runcmd:' \
        '  - [mkdir, -p, /run/security360-qa]' \
        '  - [mount, -o, "ro,nosuid,nodev", "LABEL=cidata", /run/security360-qa]' \
        "  - [bash, /run/security360-qa/guest.sh, $mode, $baseline]" >seed/user-data
    genisoimage -quiet -output "$mode.iso" -volid cidata -joliet -rock seed
    qemu-img create -q -f qcow2 -F qcow2 -b "$image_dir/$image" "$mode.img" 24G
    echo "Testing $mode in a clean Ubuntu guest..."
    timeout 48m qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 2400 -nodefaults \
        -drive "file=$mode.img,if=virtio,format=qcow2" -drive "file=$mode.iso,media=cdrom,readonly=on" \
        -nic user,model=virtio-net-pci -display none -serial "file:$mode.log" -monitor none -no-reboot
    grep -F "SECURITY360-QA $mode PASS installed version" "$mode.log" || {
        grep -F "SECURITY360-QA $mode " "$mode.log" | tail -4 >&2 || true
        grep -E 'File ".*/installed_cookie_gate\.py", line [0-9]+, in |AssertionError: network gate: status=[a-z]+, count=[0-9]+|Network workflow failed type=[A-Za-z]+' "$mode.log" | tail -3 >&2 || true
        exit 1
    }
    if [[ -n ${QA_BROWSER_BUNDLE:-} ]]; then
        grep -F "SECURITY360-QA $mode PASS OpenAPI browser import" "$mode.log"
    fi
done
