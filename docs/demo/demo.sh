#!/usr/bin/env bash
# Runs the commands of the demo video (docs/demo/demo-script.txt), one step at a
# time. Each step prints its command, runs it, and waits for Enter.
#
#   docs/demo/demo.sh            # all steps
#   docs/demo/demo.sh 4          # start at step 4
#   docs/demo/demo.sh 1 2 3 5 6 7  # only these steps (the 5-minute video)
#
# Uses target/release/cpsa-tutor (override with TUTOR=...), which finds CPSA
# in ~/.cabal/bin. Output goes to out/demo/ (ignored by git).

set -u
cd "$(dirname "$0")/../.."

TUTOR=${TUTOR:-target/release/cpsa-tutor}
OUT=out/demo
START=1
ONLY=""
if [ $# -eq 1 ]; then START=$1; elif [ $# -gt 1 ]; then ONLY=" $* "; fi
N=0

[ -x "$TUTOR" ] || { echo "missing $TUTOR: run cargo build --release first"; exit 2; }
mkdir -p "$OUT"

bold=$(tput bold 2>/dev/null || true); dim=$(tput dim 2>/dev/null || true); reset=$(tput sgr0 2>/dev/null || true)

step() {
  N=$((N + 1))
  [ "$N" -lt "$START" ] && return 1
  [ -n "$ONLY" ] && [[ "$ONLY" != *" $N "* ]] && return 1
  echo
  echo "${bold}== Step $N: $1 ==${reset}"
  return 0
}

run() {
  echo "${dim}\$ $*${reset}"
  eval "$@"
  echo
  read -rp "  [Enter to continue] " _
}

if step "Kerberos V5: the model fills the three gaps the rules leave"; then
  run "$TUTOR data/spore/kerberos.txt -o $OUT/kerberos"
fi

if step "The prompt the model saw for the key Ku, and its answer"; then
  run "jq -r '.translation.gaps[] | select(.gap.id==\"key:Ku\") | .attempts[0].prompt' $OUT/kerberos/log.json"
  run "jq -r '.translation.gaps[] | select(.gap.id==\"key:Ku\") | .attempts[0] | \"accepted: \\(.accepted)   answer: \\(.answer)\"' $OUT/kerberos/log.json"
fi

if step "Z3 catches a mistake: message 6 encrypted with the name A, not A's key"; then
  run "diff data/spore/nspk.txt docs/demo/nspk-name-as-key.txt"
  run "$TUTOR docs/demo/nspk-name-as-key.txt -o $OUT/name-as-key"
fi

if step "The generated CPSA model"; then
  run "sed -n '1,45p' $OUT/kerberos/kerberos.scm"
fi

if step "Needham-Schroeder public key, end to end"; then
  run "$TUTOR data/spore/nspk.txt -o $OUT/nspk"
fi

if step "The questions"; then
  run "cat $OUT/nspk/questions.txt"
fi

if step "The answers"; then
  run "cat $OUT/nspk/answers.txt"
fi

if step "The summary: goals, verdicts and evidence"; then
  run "sed -n '/^What CPSA found/,/^Roles running together/p' $OUT/nspk/summary.txt"
fi

if step "The prompt for rewording the question stems, from log.json"; then
  run "jq -r '.llm_calls[] | select(.task==\"question stems\") | .prompt' $OUT/nspk/log.json"
fi

echo "${bold}Done.${reset}"
