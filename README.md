# cpsa-tutor

`cpsa-tutor` turns a security protocol, written in the Alice-and-Bob notation of the
[SPORE](http://www.lsv.fr/Software/spore/) repository, into three things:

* a model for [CPSA](https://github.com/mitre/cpsa), the Cryptographic Protocol Shapes Analyzer;
* practice questions about the protocol and the attacks CPSA finds;
* their answers.

It is the code for the CMSC 612 project *A Neurosymbolic Assistant for Learning Cryptographic Protocol Analysis
with CPSA*.

Symbolic tools decide everything the output says is true: translation rules, the Z3 SMT solver and CPSA. The
language model, DeepSeek-R1-Distill-Llama-8B (prompted only, run on the CPU), does three things:

* fills gaps in a specification that the rules cannot decide;
* writes an explanation of each verdict;
* rewords question stems.

Each of its outputs is checked before it is used.

## Usage

```sh
cpsa-tutor data/spore/nspk.txt              # writes out/nspk/
cpsa-tutor my_protocol.txt -o results/      # writes results/
```

| Output | Contents |
|---|---|
| `<name>.scm` | the CPSA model, with the skeletons it was analyzed with |
| `questions.txt` | the protocol, the attack CPSA found (honest principals' events only), and the questions |
| `answers.txt` | for each question: the answer, why, and where the answer key comes from; the BEST-fix trials; the attack with the adversary's steps |
| `summary.txt` | the security goals, CPSA's verdict on each, an explanation, and the evidence |
| `cpsa/` | CPSA's input and output for every skeleton, with diagrams when `cpsa4graph` sits next to `cpsa4` |
| `log.json` | all of the above as data, plus every language model call (prompt, reasoning, output, verdict of the checks) |

Options:

| Option | Meaning |
|---|---|
| `-o DIR` | output folder (default `out/<name>`) |
| `--cpsa BIN` | CPSA 4 executable (default `~/.cabal/bin/cpsa4`, else `cpsa4` on the `PATH`) |
| `--time-limit N` | seconds per CPSA run (default 30) |
| `--no-llm` | no language model: rules, CPSA and templates only; a run takes seconds |
| `--model FILE` | the model file (default `models/DeepSeek-R1-Distill-Llama-8B-Q4_K_M.gguf`) |
| `--think N`, `--threads N`, `--cache DIR` | reasoning budget for gaps, CPU threads, answer cache (default `.llm-cache/`) |

With the model, a session takes about 4–5 minutes on an 8-core laptop CPU. Answers are cached, so a re-run takes
seconds.

`study/nspk/` and `study/spliceas/` hold example output for Needham–Schroeder public key and SPLICE/AS.

## Install

You need:

* Rust 1.82 or newer;
* the Z3 library (`pacman -S z3` or `apt install libz3-dev`);
* cmake, a C++ compiler and libclang, to build llama.cpp;
* CPSA 4, from `cabal install cpsa`, which puts `cpsa4` and `cpsa4graph` in `~/.cabal/bin`.

```sh
scripts/download-model.sh        # DeepSeek-R1-Distill-Llama-8B, Q4_K_M, 4.9 GB, into models/
cargo build --release            # target/release/cpsa-tutor
```

`cargo build --release --no-default-features` builds without the model, which is much faster.

## How it works

1. **Translate** (`src/translator/`).
   * The SPORE file is parsed and normalized.
   * Type rules map SPORE types to CPSA sorts.
   * Whatever the rules cannot decide becomes a *gap* with a closed set of options. Gaps are undeclared
     identifiers, function symbols, the owners of keys, and informal lines. The model picks one option. Its answer
     must name a listed option, or it is asked again once and then a default is used.
   * Role projection turns each `A -> B : m` into a `send` and a `recv`. Parts a role cannot read become opaque
     `mesg` variables. A public key in a certificate that does not name its owner becomes an `akey` variable.
2. **Skeletons** (`src/skeletons.rs`). Every model gets a point of view per role, every combination of roles, and a
   leak check per fresh value.
3. **Z3** (`src/checker/`). Every declaration and every use of a variable is a tracked constraint over CPSA's
   sorts. Each unsat core is minimized into a plain-language error. The model must be `sat` before CPSA runs.
4. **CPSA** (`src/runner.rs`). One run per skeleton, with nonce checking and a time limit.
5. **Goals** (`src/analysis.rs`). Authentication and secrecy goals come from the specification. Each verdict, and
   its evidence, is read off CPSA's shapes. The model writes a paragraph per goal (`src/explain.rs`); a paragraph
   is kept only if it states the computed verdict.
6. **Questions** (`src/attack.rs`, `src/questions.rs`). In the shape of the first failing goal, the *key step* is
   the adversary event that reuses an honest message with the fewest names changed. There are five questions:
   attack step, requirement, BEST fix, secrecy and definition. Every option and every answer key is computed
   symbolically. For the BEST-fix question, each option changes the protocol and is re-run in CPSA. The model
   only rewords the stems.

## Tests

```sh
cargo test --no-default-features
```

There are 11 unit tests and 10 pipeline tests: translation of all 44 SPORE protocols, Z3's error messages, the
attack trace and the questions, and Needham–Schroeder and SPLICE/AS end to end. The end-to-end tests need CPSA 4
and are skipped without it.

## Layout

| Path | Contents |
|---|---|
| `src/main.rs` | the command line |
| `src/session.rs` | the pipeline and the output files |
| `src/translator/` | SPORE parser, type rules, gaps, the language model (`llm/`), role projection, CPSA writer |
| `src/checker/` | the Z3 checker |
| `src/*.rs` | skeletons, CPSA runner, goal analysis, explainer, attack trace, questions |
| `data/spore/` | 44 SPORE protocols, extended with requirements and claimed attacks |
| `study/` | example output |
| `docs/` | the milestone supplement and the demo script |
