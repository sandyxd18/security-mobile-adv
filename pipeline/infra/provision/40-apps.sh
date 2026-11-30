#!/usr/bin/env bash
# Mirror the test apps listed in apps.conf into local bare repositories and
# install a post-receive hook that tells Jenkins to poll the matching job.
# Run inside the VM as the lab user after 30-jenkins-git-mail.sh.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
GIT_ROOT=/srv/git
CONF="${1:-$HERE/../apps.conf}"

hook() {
  cat <<'EOF'
#!/bin/sh
# Ask Jenkins to poll every job that uses this repository (HTTPS, verified
# against the lab CA in the system trust store).
repo="file://$(pwd)"
curl -fsS -o /dev/null "https://127.0.0.1:8080/git/notifyCommit?url=$repo" \
  && echo "jenkins: scan requested for $repo" \
  || echo "jenkins: could not reach Jenkins, scan not triggered"
EOF
}

grep -vE '^\s*(#|$)' "$CONF" | while read -r name _build _pkg upstream _args; do
  bare="$GIT_ROOT/$name.git"
  if [ ! -d "$bare" ]; then
    git clone -q --bare "$upstream" "$bare"
    # Keep only the default branch as "main" so jobs have a stable target.
    head="$(git -C "$bare" symbolic-ref --short HEAD)"
    if [ "$head" != "main" ]; then
      git -C "$bare" branch -m "$head" main
      git -C "$bare" symbolic-ref HEAD refs/heads/main
    fi
  fi
  hook > "$bare/hooks/post-receive"
  chmod +x "$bare/hooks/post-receive"
  echo "$name -> $bare"
done

# The pipeline repository itself (pushed from the host, see README).
if [ ! -d "$GIT_ROOT/security-mobile-adv.git" ]; then
  git init -q --bare "$GIT_ROOT/security-mobile-adv.git"
fi
