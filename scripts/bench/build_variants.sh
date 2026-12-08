#!/usr/bin/env bash
# Build the modules compared in the E1 experiment.
#
#   v0-kthread  origin/kthread_test + variants/v0-kthread.patch
#               one kthread per connection, dummy "Hello World!" response
#   v1-cmwq     origin/CMWQ_test   + variants/v1-cmwq.patch
#               one work item per connection on alloc_workqueue(.., 0, 0)
#   v2-printk   commit 2bac8ea: the file server before the hot-path pr_info
#               was removed (only for E4, to measure what logging cost)
#   v2-current  the checked-out tree (file serving, MIME, chunked encoding)
#
# v0 and v1 differ only in how a connection is dispatched; both patches
# remove the per-request pr_info, and v1 also backports the fixes that make
# CMWQ_test correct (see the patch headers). That is what lets E1 attribute a
# throughput difference to the dispatch mechanism and nothing else.
#
# Output: build/ko/<variant>.ko

source "$(dirname "$0")/common.sh"

[ -d "$KDIR" ] || die "kernel build dir '$KDIR' not found (set KDIR=...)"
mkdir -p "$KO_DIR" "$BUILD_DIR/src"
git -C "$ROOT" worktree prune

build_tree() {
    local dir=$1 name=$2
    log "building $name"
    make -s -C "$dir" http_parser.c >/dev/null
    make -s -C "$KDIR" M="$dir" modules
    cp "$dir/khttpd.ko" "$KO_DIR/$name.ko"
}

prepare_worktree() {
    local name=$1 ref=$2 patch=$3
    local dir=$BUILD_DIR/src/$name
    git -C "$ROOT" fetch -q origin "${ref#origin/}" 2>/dev/null || true
    if [ -d "$dir" ]; then
        git -C "$ROOT" worktree remove --force "$dir"
    fi
    git -C "$ROOT" worktree add -q --detach "$dir" "$ref"
    if [ -n "$patch" ]; then git -C "$dir" apply "$patch"; fi
    echo "$dir"
}

dir=$(prepare_worktree v0-kthread origin/kthread_test \
      "$ROOT/scripts/bench/variants/v0-kthread.patch")
build_tree "$dir" v0-kthread

dir=$(prepare_worktree v1-cmwq origin/CMWQ_test \
      "$ROOT/scripts/bench/variants/v1-cmwq.patch")
build_tree "$dir" v1-cmwq

dir=$(prepare_worktree v2-printk 2bac8ea "")
build_tree "$dir" v2-printk

build_tree "$ROOT" v2-current

make -s -C "$ROOT" htstress
log "modules in $KO_DIR:"
ls -l "$KO_DIR" >&2
