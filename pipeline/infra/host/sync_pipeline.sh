#!/usr/bin/env bash
# Publish the working copy of pipeline/ to the VM's Git server, where the
# Jenkins jobs read the Jenkinsfile (file:///srv/git/security-mobile-adv.git,
# branch feat/pipeline-simulation). The snapshot is committed inside the VM
# only, so this works without committing in the host repository.
#
# Usage: sync_pipeline.sh [message]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
MSG="${1:-sync pipeline from host $(date -Iseconds)}"
BRANCH="${PIPELINE_BRANCH:-feat/pipeline-simulation}"
SSH=(ssh -i "$HOME/.ssh/mobsec-lab" -p "${VM_SSH_PORT:-2222}"
     -o UserKnownHostsFile="$HOME/.ssh/known_hosts_mobsec" -o BatchMode=yes
     "${VM_USER:-$USER}@127.0.0.1")

tar -C "$REPO_ROOT" --exclude='__pycache__' --exclude='*.pyc' -cf - pipeline \
  | "${SSH[@]}" "set -e
    stage=\$HOME/pipeline-src
    [ -d \$stage/.git ] || git init -q -b '$BRANCH' \$stage
    rm -rf \$stage/pipeline && tar -C \$stage -xf -
    cd \$stage
    git add -A
    git -c user.name=mobsec-lab -c user.email=lab@mobsec-lab.local \
      commit -q -m '$MSG' || echo 'no changes'
    git push -q -f /srv/git/security-mobile-adv.git HEAD:refs/heads/$BRANCH
    git log --oneline -1"
