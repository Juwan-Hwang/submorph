#!/bin/sh
# Downloads one proxy kernel for scripts/kernel-check.py and prints the path
# of its binary on the last line of stdout.
#
#   scripts/fetch-kernel.sh sing-box v1.12.0 DIR
#   scripts/fetch-kernel.sh xray v26.11.9 DIR
#   scripts/fetch-kernel.sh mihomo v1.19.34 DIR
#   scripts/fetch-kernel.sh mihomo Prerelease-Alpha DIR
#   scripts/fetch-kernel.sh clash-premium 2023.08.17 DIR
#
# sing-box, Xray-core and mihomo come from their GitHub releases through `gh` (set
# GH_TOKEN or sign in with `gh auth login`). Clash Premium's GitHub releases
# were deleted with its repository in 2023; its author's official Docker Hub
# image is still published, so the binary and the Country.mmdb shipped with
# it are copied out of that image, pinned by digest (needs docker).
set -eu
kind=$1 tag=$2 dir=$3
mkdir -p "$dir"
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "fetch-kernel: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac

case $kind in
  sing-box)
    v=${tag#v}
    gh release download "$tag" -R SagerNet/sing-box -p "sing-box-$v-linux-$arch.tar.gz" -O - \
      | tar xz -C "$dir"
    bin="$dir/sing-box-$v-linux-$arch/sing-box"
    ;;
  xray)
    case $arch in amd64) xarch=64 ;; arm64) xarch=arm64-v8a ;; esac
    # the release zip carries geoip.dat and geosite.dat, which Xray reads
    # from its own directory
    gh release download "$tag" -R XTLS/Xray-core -p "Xray-linux-$xarch.zip" -O "$dir/xray-$tag.zip"
    mkdir -p "$dir/xray-$tag"
    unzip -oq "$dir/xray-$tag.zip" -d "$dir/xray-$tag"
    rm "$dir/xray-$tag.zip"
    bin="$dir/xray-$tag/xray"
    chmod +x "$bin"
    ;;
  mihomo)
    if [ "$tag" = Prerelease-Alpha ]; then
      pattern="mihomo-linux-$arch-alpha-*.gz"
    else
      pattern="mihomo-linux-$arch-$tag.gz"
    fi
    bin="$dir/mihomo-$tag"
    gh release download "$tag" -R MetaCubeX/mihomo -p "$pattern" -O - | gunzip > "$bin"
    chmod +x "$bin"
    ;;
  clash-premium)
    [ "$tag" = 2023.08.17 ] || { echo "fetch-kernel: only Clash Premium 2023.08.17 is pinned" >&2; exit 1; }
    image=dreamacro/clash-premium@sha256:ec8d06aa37855ca1213b1f2f2da00e7fb658f4bb078137054ed539c104e459b7
    docker pull --quiet "$image" >&2
    id=$(docker create "$image")
    docker cp "$id:/clash" "$dir/clash-premium"
    docker cp "$id:/root/.config/clash/Country.mmdb" "$dir/Country.mmdb"
    docker rm "$id" >/dev/null
    bin="$dir/clash-premium"
    ;;
  *) echo "fetch-kernel: unknown kernel $kind (sing-box, xray, mihomo, clash-premium)" >&2; exit 1 ;;
esac
case $kind in
  sing-box | xray) "$bin" version >&2 ;;
  *) "$bin" -v >&2 ;;
esac
echo "$bin"
