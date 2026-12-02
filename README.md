# A Neurosymbolic Assistant for Learning Cryptographic Protocol Analysis with CPSA

This is the code for the CMSC 612 project *A Neurosymbolic Assistant for Learning Cryptographic Protocol Analysis
with CPSA*. A student gives the assistant a protocol in the Alice-and-Bob notation of the SPORE repository. The
assistant then:

1. translates it into a CPSA model;
2. generates the skeletons and checks everything with Z3;
3. runs CPSA;
4. explains which security goals hold;
5. writes questions about the protocol and the attacks CPSA found, with checked answer keys.

A second mode gives feedback on a CPSA model the student wrote.

Symbolic tools decide what is true: rules, Z3 and CPSA. The language model, DeepSeek-R1-Distill-Llama-8B
(prompted only), fills gaps, explains and rewords question stems, and each of its outputs is checked.

## Layout

| Directory | What it is |
|---|---|
| `tutor/` | **`cpsa-tutor`**, the command-line tool: skeleton generator, CPSA runner, shape analysis and attack trace, explainer, question generator, `explain` and `check` modes |
| `translator/` | `spore2cpsa`: the SPORE parser and normalizer, and the neurosymbolic translator |
| `z3-checker/` | `cpsa-z3check`: the Z3 checker for CPSA models |
| `data/spore/` | the 44 SPORE protocols, extended with requirements and claimed attacks |
| `scripts/` | `download-model.sh`, which fetches the model's GGUF and checks it |

Each crate's README explains its algorithms.

## Quick start

You need:

* Rust;
* the Z3 library;
* cmake, a C++ compiler and clang (to build llama.cpp);
* a CPSA 4 executable.

```sh
scripts/download-model.sh                       # DeepSeek-R1-Distill-Llama-8B, Q4_K_M, 4.9 GB
cd tutor && cargo build --release && cd ..
export CPSA_BIN=/path/to/cpsa4
tutor/target/release/cpsa-tutor explain data/spore/spliceas.txt           # study/spliceas/
tutor/target/release/cpsa-tutor check my_model.scm --against data/spore/spliceas.txt
```

With `--no-llm`, every stage runs without the model in a few seconds, using templates in place of its prose. With
the model, on an 8-core laptop CPU, a session takes about 4–5 minutes (SPLICE/AS: 4.4 min). Model answers are cached in `.llm-cache/`,
so re-runs are fast.
