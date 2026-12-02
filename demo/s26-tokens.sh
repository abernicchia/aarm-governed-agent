# Helper for demo/S26.steps. Source it (do not execute it) from the repo root, in the CLIENT pane:
#
#   source demo/s26-tokens.sh
#
# It sets three variables, each a delegation token signed with the host's research identity
# (.governance/identities/), as in AARM-SCENARIOS.md S26:
#   TOKEN   covers the calculator              (valid)
#   NARROW  covers only get_current_time       (valid, but the scope does not cover the calculator)
#   FORGED  covers the calculator, but is signed by a different research key (throwaway identity dir)
# Works in bash and zsh. Only the token lengths are printed, so no long token fills the screen.

mint() {  # usage: mint <tool> [identity-dir]
  (
    cd src/governed-assistant || exit 1
    if [ -n "${2:-}" ]; then export GOVERNANCE_IDENTITY_DIR="$2"; fi
    .venv/bin/python -W ignore -c '
import sys
from governance_identity import bootstrap_identities, delegation_token
from tools import ALLOWED_TOOLS
bootstrap_identities(allowed_tools=ALLOWED_TOOLS)
print(delegation_token(sys.argv[1]))' "$1"
  )
}

TOKEN=$(mint calculator)
NARROW=$(mint get_current_time)
FORGED=$(mint calculator "$(mktemp -d)")

echo "TOKEN (calculator) = ${#TOKEN} chars | NARROW (get_current_time) = ${#NARROW} chars | FORGED (other key) = ${#FORGED} chars"
