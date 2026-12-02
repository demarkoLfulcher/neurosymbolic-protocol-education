# cpsa-tutor

The study assistant from the project report, as a command-line tool. It runs the whole pipeline of the report's
Figure 2.3:

```
spec → parser + normalizer → neurosymbolic translator → skeleton generator → Z3 checker → cpsa
     → explainer → question generator → study folder
```

The questions are about the protocol specification and the attacks CPSA found. The tool does not generate a
story; the attack is shown as CPSA's shape found it.

Symbolic components decide everything a student is told is true: the translator's rules, the Z3 checker, CPSA,
the shape analysis (including the attack trace and its key step), and the CPSA re-runs behind the "BEST fix" answer
key. DeepSeek-R1-Distill-Llama-8B, prompted only, does three things, and every output is checked:

* fills translation gaps;
* explains the verdicts;
* rewords the question stems.

The tool also works with no model (`--no-llm`). It then uses templates in place of the model's prose.

## Build and run

```sh
scripts/download-model.sh                         # once: the model GGUF into models/
cd tutor && cargo build --release                  # compiles llama.cpp too (cmake, C++ compiler, clang)
export CPSA_BIN=~/Projects/auto-cpsa/bin/cpsa4     # or pass --cpsa
cpsa-tutor explain data/spore/spliceas.txt         # writes study/spliceas/
cpsa-tutor check my_splice.scm --against data/spore/spliceas.txt
```

| Option | Meaning |
|---|---|
| `--out DIR` | study folder (default `study/<name>`) |
| `--cpsa BIN` | CPSA executable (default: `$CPSA_BIN`, or `cpsa4`/`cpsa` on the `PATH`) |
| `--time-limit N` | seconds per CPSA run (default 30) |
| `--no-llm` | rules, CPSA and templates only (a SPLICE/AS session takes about 2 s) |
| `--model`, `--think`, `--threads`, `--cache` | the model file, its reasoning budget, its CPU threads, and the answer cache |

## `explain`: the six stages

```
$ cpsa-tutor explain data/spore/spliceas.txt --out study/spliceas
[1/6] translate ......... ok    study/spliceas/spliceas.scm (3 roles, 0 gap(s))
      note: AS's messages 4, 5 repeat its first 2 with other names; the as role keeps one copy
[2/6] skeletons ......... 10    3 points of view, 4 combinations, 3 leak checks
[3/6] Z3 checks ......... 10/10 sat
[4/6] cpsa .............. done  study/spliceas/cpsa/ (10 runs, 24 shapes, 0 unfinished)
[5/6] explain ........... done  study/spliceas/summary.md
[6/6] questions ......... done  study/spliceas/questions.md (5 question(s), from the spec and the attack; 0 stem(s) reworded by the model)

Point of view: c: 1 shape(s). Authentication of AS to C fails: C's key pk-s, which C takes to be s's, is (pubk s-0).
See questions.md, Q1-Q5.
```

That run used `--no-llm`. The run with the model is shown under [SPLICE/AS](#splice-as) below.

The study folder contains:

| File | Contents |
|---|---|
| `<name>.scm` | the generated CPSA model and its skeletons |
| `cpsa/NN-*.txt`, `.xhtml` | each skeleton's CPSA output and its diagram (drawn by `cpsa4graph`, when it sits next to CPSA) |
| `summary.md` | the protocol, requirements and claimed attacks; the goals and verdicts; an explanation per goal; the evidence; every run |
| `questions.md` | the protocol, the attack CPSA found (the honest principals' events), up to five questions with answers, the fix trials, and the attack with the adversary's steps |
| `report.json` | everything above, plus every model call: prompt, reasoning trace, output, and whether it was accepted |

### 1. Translate (`../translator`)

See the translator's README. For this stage, one rule added for SPLICE/AS matters:

* **Certificate keys.** A public key received in a certificate is bound to its owner only if the certificate
  names the owner. Otherwise the receiving role knows it only as some key, an `akey` variable, and CPSA decides
  whose key it is.

In SPLICE/AS, message 2 `{AS, C, N1, pk(S)}sk(AS)` does not name S, so C's view is `pk-s : akey`. This is exactly
the public-key substitution flaw that SPORE lists. In Needham–Schroeder, `{KPb, B}KSs` names B, so the model stays
as in Listing 2.

### 2. Skeleton generator (`src/skeletons.rs`, report §2.4.3)

The generator is deterministic and gives every model the same kinds of skeleton:

* a **point of view** per role (`defstrandmax`);
* a **combination** for every set of two or more roles, with shared variables;
* a **leak check** per `uniq-orig` value: the creating role plus a `deflistener`.

Every skeleton makes the private keys of the names it uses `non-orig`, along with the `ltk`s whose two names it
uses, unless a strand sends that key in readable form.

### 3. Z3 checks (`../z3-checker`)

The full model, including the skeletons, must be `sat` before CPSA runs.

### 4. CPSA (`src/runner.rs`)

CPSA runs once per skeleton, with nonce checking (`-c`) and a wall-clock limit (`--time-limit` where the build has
it, and a kill in any case). A run is **complete** when CPSA prints "Nothing left to do". It is **stopped** on
"…aborting run" (time limit, step limit or strand bound). Shapes are read with the Z3 checker's S-expression loader,
including CPSA's `maps`, which give the shape strand for each skeleton strand.

### 5. Shape analysis and explainer (`src/analysis.rs`, `src/explain.rs`)

The goals come from the specification, so a student's model can be judged on the same goals:

* **Authentication of R' to R**, for every role R that receives an encrypted message from R'. The goal holds when
  every shape of R's point of view has an R' strand that agrees with R on who the two of them are (their own name
  variables). It also needs every certificate key R accepted to belong to the principal R takes it for.
* **Secrecy of v**, for every fresh value v that its creator never sends in the clear. The goal holds when the
  leak check has no shape.

If CPSA could not finish, the goal is **inconclusive**, unless a shape found before it stopped already shows a
violation. The evidence quotes the shapes, for example:

> C's key pk-s, which C takes to be s's, is (pubk s-0); there is no server strand: C completes its run without S
> taking part.

The model writes one paragraph per goal, tagged `[g1]`, `[g2]`, … It gets the protocol, the requirements, the
claimed attacks, and the verdicts with their evidence. A paragraph is kept only if it states its goal's verdict and
does not contradict it; otherwise the paragraph is built from the evidence, and the summary marks it as such.

### 6. Questions (`src/attack.rs`, `src/questions.rs`, report §2.4.8)

**The attack.** The attack is the shape of the first failing authentication goal. Its nodes are the events. A
receive whose message no strand sent in exactly that form was built by the adversary, so an adversary event is
inserted before it. Events are numbered in an order the shape allows; ties follow the protocol's message order.

**The key step.** Among the adversary events, the key step is the one that reuses an honest principal's earlier
message with the fewest atoms changed, or unchanged but delivered to someone else. The earlier message must
precede it in the shape. This finds the step the literature describes:

* SPLICE/AS: the adversary takes C's message 1, `(cat c s n1)`, and changes `s` to `s-0` before AS sees it.
* Needham–Schroeder: the adversary takes A's message 3 to `b-0`, `(enc na a (pubk b-0))`, and re-encrypts it for
  `b`. This is Lowe's attack.

`questions.md` shows the protocol and the honest principals' events of the attack. It leaves the adversary's steps
for the student to find, and lists them only at the end, inside a collapsed block.

**Questions.** The model only rewords the stems. A reworded stem is kept only if it has the following properties:

* it is one question;
* it keeps the stem's message notation;
* it does not contain the answer.

Options and answer keys are symbolic:

| Question | Answer key from |
|---|---|
| Attack step | the shape. "Where did this message come from?" The key names the honest message the adversary reused and what it changed. Each distractor is false by the shape: (1) the claimed sender sent it (no strand did); (2) a replay of another honest message (that message differs); (3) made up from scratch (it carries an honest principal's fresh value). |
| Requirement | the goal the attack violates. The other options are goals this attack does not violate. With no attack, the key is a goal CPSA shows holding and the distractors are goals that fail. |
| BEST fix | CPSA re-runs. Each option adds a principal's name inside one encrypted message and re-runs the point of view. The key's re-run satisfies the goal; every distractor's re-run still violates it. |
| Secrecy | the leak-check runs. The options are sets of the protocol's fresh values, and the key is the set whose leak checks have a shape. |
| Definition | the CPSA model: the send and receive events for the message of the key step (or the first encrypted message) |

For SPLICE/AS the fix trials find exactly one repair: adding S's name to message 2. That is Hwang and Chen's fix,
SPORE's `spliceas2`.

## SPLICE/AS

<a id="splice-as"></a>This session ran with DeepSeek-R1-Distill-Llama-8B on a Ryzen 7 7730U CPU. The full output is
in `study/spliceas/`.

```
[4/6] cpsa .............. done  study/spliceas/cpsa/ (10 runs, 24 shapes, 0 unfinished)
      explain shapes ... 200 s  (prompt 947 tokens, 0 reused, read in 26 s; 582 tokens written)
[5/6] explain ........... done  study/spliceas/summary.md
      fix trial: Add S's name inside the encryption in message 2: holds
      fix trial: Add AS's name inside the encryption in message 3: fails
      ...
      question stems ... 61 s  (prompt 1116 tokens, 398 reused, read in 20 s; 138 tokens written)
[6/6] questions ......... done  study/spliceas/questions.md (5 question(s), from the spec and the attack; 4 stem(s) reworded by the model)

Point of view: c: 1 shape(s). Authentication of AS to C fails: C's key pk-s, which C takes to be s's, is (pubk s-0).
See questions.md, Q1-Q5.
```

| Stage | Result |
|---|---|
| verdicts (symbolic) | all four authentication goals and N2's secrecy fail; every run complete |
| explanation | all five paragraphs accepted (each states its verdict) |
| attack step (Q1) | AS accepts message 1, `(cat c s-0 n1)`. The key: "The adversary took c's message 1 to as, `(cat c s n1)`, and changed s to s-0". This is the substitution in SPORE's claimed attack. |
| requirement (Q2) | authentication of AS to C, from C's point of view |
| BEST fix (Q3, CPSA re-runs) | 6 trials. Only "add S's name to message 2" repairs the goal (Hwang and Chen's fix). |
| secrecy (Q4) | "Can the adversary learn N2?" The key is yes: the leak check has a shape. |
| definition (Q5) | message 1 in roles `c` and `as` |
| question stems | 4 of 5 rewordings accepted. The secrecy rewording was rejected, so its template stem is kept. |

The session took 4.4 minutes, 261 s of it in the model.

The checks on the explainer guarantee that each paragraph states its goal's verdict, not that every detail is
right. In an earlier run, for example, the g3 paragraph blamed "the server's key", while the key that is
substituted is C's, as S sees it. The verdicts, the evidence, the attack trace, the options and the answer keys are
all symbolic and unaffected. The summary lists the evidence beside each paragraph.

## Speed

Generation runs at about 5 tokens per second on this CPU, so the time goes into what the model writes. Three
measures keep it down:

1. **Per-task reasoning budgets.** Question stems skip the reasoning trace: the engine opens the answer with an
   empty `<think></think>`. The explainer keeps 256 tokens of reasoning. Translation gaps keep `--think`, which
   defaults to 512.
2. **No story.** The tool used to cast characters and narrate the attack, with up to three narration tries. Both
   steps are gone; the questions use the attack trace directly.
3. **A shared prompt prefix.** Every prompt in a session starts with the same block: the protocol, its requirements
   and its claimed attacks. The engine keeps the common prefix of consecutive prompts in its KV cache and does not
   re-read it.

Needham–Schroeder public key, same machine:

| | With the story | Questions only |
|---|---|---|
| explain | 142 s | 142 s (same prompt) |
| cast + narrate | 70 + 180 + 136 s | — |
| question stems | 84 s | 82 s |
| **model time** | **613 s** | **224 s** |
| **wall clock** | **10.3 min** | **about 4 min** (this re-run took 1.7 min with the explanation cached; add its 142 s) |

## `check`: feedback on a student's model (`src/check.rs`)

1. The Z3 checker reports errors in plain language. A model with errors stops here:

   ```
   Z3: unsat. 1 error(s) in my_splice.scm:
   error: Role c, event 3: (enc n2 s) uses the name s as a key
       Did you mean (pubk s)? Names are public, so the adversary could decrypt this.
   ```

2. The reference model is translated from the spec. Each of the student's roles is matched to a reference role,
   by name or else by the shape of its trace. Variables are matched by walking the two traces side by side.
3. Both models get the generated skeletons and go through CPSA. The student's shapes are read with the reference
   goals, and the verdicts are compared:

   ```
   g1   DIFFERENT reference fails        yours holds        Authentication of AS to C: ...
   ```

   This is the verdict for a model that writes `(pubk s)` for the certified key. That model hides the
   key-substitution attack.

## Tests

```sh
cargo test --no-default-features                                          # no CPSA: 9 tests run
CPSA_BIN=~/Projects/auto-cpsa/bin/cpsa4 cargo test --no-default-features  # all 12
```

* The skeleton generator gives the report's 9 skeletons for Needham–Schroeder. All 300+ skeletons generated
  across the 44 SPORE protocols pass the Z3 checker.
* A saved CPSA output for SPLICE/AS's client view (no CPSA needed) checks four things:
  * the key-substitution evidence;
  * the attack, in which the adversary rewrites message 1 as event e2. Its key step is C's message 1 with `s`
    changed to `s-0`;
  * the attack-step question: its stem, its key, and its three distractors. The honest-events listing leaves out
    the adversary;
  * the secrecy question, for one value and for two values. An inconclusive value gives no question.
* With CPSA:
  * `explain` on SPLICE/AS: all 10 runs complete, no `scenario.md` is written, and the BEST-fix key is "add S's
    name to message 2", with every distractor re-run and still failing;
  * Needham–Schroeder's B-to-A authentication fails, and Lowe's fix makes it hold. The attack's key step is A's
    message 3 re-encrypted for `b`, and the secrecy key is "Only Nb";
  * `check` gives the same verdicts for the reference model, stops on a Z3 error, and reports DIFFERENT for the
    naive model.
