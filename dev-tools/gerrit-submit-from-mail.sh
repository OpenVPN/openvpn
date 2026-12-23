#!/bin/bash

# Assertions:
#  - there is a remote called "gerrit" that can be used to
#    pushed to gerrit. Create it with
#    git remote add gerrit ssh://<yourgerritusername>@gerrit.openvpn.net:29418/openvpn.git
# - the master branch does not contain pending commits, move them to branches
# - the Gerrit commit-msg hook is installed, so that commits get Change-Id on --amend
#   automatically.
#
# Usage:
# - Pipe mail to this script on stdin
# - You can specify the target branch as the first argument to the script
#   if it is not master.

set -eu

TARGET_BRANCH=${1:-master}
SOURCE_DIR=$(dirname $(readlink -e "${BASH_SOURCE[0]}"))
GIT="git -C $(git -C $SOURCE_DIR rev-parse --show-toplevel)"
TIMESTAMP=$(date +%Y%m%dT%H%M%S)

$GIT checkout $TARGET_BRANCH
$GIT checkout -B mail-submit-${TIMESTAMP}
$GIT am

# Gerrit needs a Change-Id trailer
if ! $GIT log -n1 --format=%B | grep -qE '^Change-Id: I[0-9a-f]{40}$'; then
    echo NOTE: Change-Id missing. Amending the commit to create one.
    $GIT commit --amend --no-edit
fi

warnings=0
if $GIT log -n1 --format=%an | grep -q "via Openvpn-devel"; then
    echo WARNING: Author contains \"via Openvpn-devel\"
    echo Try to get an actual email-adress from the submitter!
    warnings=$((warnings + 1))
fi

if ! $GIT log -n1 --format=%b | grep -qi "signed-off-by:"; then
    echo WARNING: Signed-off-by: line missing
    echo Consider adding it.
    warnings=$((warnings + 1))
fi

if [ "$warnings" -gt 0 ]; then
    echo Please fix the $warnings warnings above before pushing.
    echo Push the changes with $GIT push gerrit HEAD:refs/for/$TARGET_BRANCH
else
    echo $GIT push gerrit HEAD:refs/for/$TARGET_BRANCH
fi
