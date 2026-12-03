#!/usr/bin/env bash
set -euo pipefail

profile=$1
work_dir=$(realpath -m "$2")
mkdir -p "$work_dir/bin"

build_iperf() {
  local name=$1 sha=$2
  shift 2
  local url archive="$work_dir/$name.tar.gz" source_dir="$work_dir/source"
  mkdir -p "$source_dir"
  for url in "$@"; do
    if curl --fail --location --silent --show-error --retry 2 --connect-timeout 10 --max-time 45 "$url" -o "$archive" &&
      printf "%s  %s\n" "$sha" "$archive" | sha256sum --check; then
      tar -xzf "$archive" --strip-components=1 -C "$source_dir"
      (cd "$source_dir" && ./configure && make -j "$(nproc)")
      ln -sfn "$source_dir/src/${name%%-*}" "$work_dir/bin/${name%%-*}"
      return 0
    fi
  done
  return 1
}

case "$profile" in
  iperf2-ubuntu|iperf3-ubuntu)
    package=iperf
    if [[ $profile == iperf3-ubuntu ]]; then package=iperf3; fi
    if ! command -v "$package" >/dev/null; then
      sudo apt-get update -qq
      sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y "$package"
    fi
    ln -sfn "$(command -v "$package")" "$work_dir/bin/$package"
    ;;
  iperf2-2.2.2)
    build_iperf iperf-2.2.2 4008e1dc7cdeb68605747e11e954a5b25f4646ab6d71207d979acec5de7d385a \
      https://master.dl.sourceforge.net/project/iperf2/iperf-2.2.2.tar.gz \
      https://downloads.sourceforge.net/project/iperf2/iperf-2.2.2.tar.gz
    ;;
  iperf3-3.22.1)
    build_iperf iperf3-3.22.1 de018b5252e2a7068c89fac8b35a295d83334f2b7814aa9532a2a8107b04a4a9 \
      https://downloads.es.net/pub/iperf/iperf-3.22.1.tar.gz
    ;;
  btest)
    source_dir="$work_dir/btest-rs"
    git init -q "$source_dir"
    git -C "$source_dir" fetch --depth 1 https://github.com/manawenuz/btest-rs.git a655d3bbe8ab749cefe631ec6178b7a2a4845bf0
    git -C "$source_dir" checkout --quiet --detach FETCH_HEAD
    # The reference CLI reverses the one-way rate fields in this revision.
    sed -i \
      -e 's/CMD_DIR_TX => (bw, 0),/CMD_DIR_TX => (0, bw),/' \
      -e 's/CMD_DIR_RX => (0, bw),/CMD_DIR_RX => (bw, 0),/' \
      "$source_dir/src/main.rs"
    grep -Fq 'CMD_DIR_TX => (0, bw),' "$source_dir/src/main.rs"
    grep -Fq 'CMD_DIR_RX => (bw, 0),' "$source_dir/src/main.rs"
    (cd "$source_dir" && cargo build --locked --release --bins)
    ln -sfn "$source_dir/target/release/btest" "$work_dir/bin/btest-client"
    ln -sfn "$source_dir/target/release/btest-server" "$work_dir/bin/btest-server"
    ;;
  *)
    printf "Unknown reference profile: %s\n" "$profile" >&2
    exit 1
    ;;
esac
