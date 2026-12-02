# spore-translator

This crate is the front of the project report's pipeline (Figure 2.3):

**protocol spec → parser + normalizer → neurosymbolic translator → `defprotocol`**

It reads a protocol in SPORE's Alice-and-Bob notation and writes a CPSA model in the layout of the report's
Listing 2. Rules decide everything they can. DeepSeek-R1-Distill-Llama-8B, prompted only, is asked about the items
the rules cannot decide. Every answer must pass back through the rules, and every model must pass the Z3 checker
(`../z3-checker`).

```
$ spore2cpsa translate data/spore/kerberos.txt -o kerberos.scm --report kerberos.json
[1/4] parse + normalize ..... ok   6 messages, 4 repair(s)
[2/4] type rules ............ ok   20 identifiers, 3 gap(s)
      undeclared:T1 ... timestamp   (model, 63 s, 1 attempt(s))
      undeclared:T2 ... timestamp   (model, 98 s, 1 attempt(s))
      key:Ku ... (ltk a c)   (model, 57 s, 1 attempt(s))
[3/4] project roles ......... ok   4 roles, 2 opaque field(s)
[4/4] Z3 check .............. sat
```

## Setup

```sh
scripts/download-model.sh          # DeepSeek-R1-Distill-Llama-8B Q4_K_M GGUF (4.9 GB) into models/, checksum verified
cd translator
cargo build --release              # also compiles llama.cpp: needs cmake, a C++ compiler and libclang (clang)
```

The model runs in-process through llama.cpp (the `llama-cpp-2` crate), on the CPU by default. On an 8-core laptop
it reads about 30 prompt tokens per second and writes about 5 tokens per second, so one answer takes one to two
minutes. Answers are cached in `.llm-cache/`, keyed by the model settings and the prompt, and repeated runs replay
them.

To build without the model, use `cargo build --no-default-features`. Every gap then gets its default answer.

## Usage

```
spore2cpsa translate <spec.txt> [-o out.scm] [--report out.json] [--name NAME]
                     [--model FILE] [--no-llm] [--think N] [--threads N] [--cache DIR] [--retries N]
spore2cpsa parse <spec.txt>
```

* `parse` prints what the normalizer, parser and type rules make of a spec, and lists the gaps, without running
  the model.
* `--report` writes JSON with the normalizer's repairs, the type table and the source of each entry, and every
  gap. For each gap it records the prompt, the model's reasoning trace, its answer, and whether the answer was
  accepted.
* `--think N` sets the reasoning budget (default 512 tokens). Past it, the engine closes the trace and asks for
  the answer.
* The model file is found through `--model`, `$SPORE2CPSA_MODEL`, or `models/…gguf` in this directory or a
  parent.

## How it works

### 1. Parser and normalizer (`src/parse.rs`)

The parser reads the declarations (`A, B : principal`, `PK, SK : principal -> key (keypair)`,
`h : message, symkey -> message`), `alias` and `X computes Y = …` lines, `X knows : …` lines, and numbered
message lines. It also separates out the `// Requirements` and `// Claimed attacks` sections. The term grammar is:

```
list    := item (',' item)*
item    := operand (('xor' | '+') operand)*
operand := '{' list '}' key  |  '(' list ')'  |  f '(' list ')'  |  ident
```

The normalizer repairs the irregularities found in the 44 SPORE files and records each repair in the report:

| Repair | Example |
|---|---|
| renumber labels | `1..` → `1.` (Woo–Lam Π family) |
| join wrapped lines | Kerberos messages 2–5; kaoChow3 continues at the left margin |
| insert a missing comma | `{A, Nb Kab}Kbs` (Lowe's KSL) |
| split a glued application | `succNa` → `succ(Na)` (Andrew RPC) |

A line that is not a continuation and fits no form is kept as *informal*, and the model is asked to rewrite it.
To count as a continuation, a line must follow an open line (an unclosed bracket or a trailing comma) or read as
terms by itself. This keeps "A checks that Na is fresh" from being glued onto a message.

### 2. Type rules (`src/types.rs`)

Each identifier gets a kind, following the report's Table 2.2:

* principal → `name`
* nonce / number → `text`, with `uniq-orig` for the role that creates it
* timestamp / time / lifetime → `text`, never `uniq-orig`
* userdata → `data`
* `PK(A)` / `SK(A)` → `(pubk a)` / `(privk a)`
* `shared(A, S)` → `(ltk a s)`
* `h`, `succ` and `xor` → `hash`, `(cat n "1")` and the xor macro

Some rules use how an identifier is used:

* A sender or receiver that is never declared is a principal (B in Wide Mouthed Frog).
* A key that is sent in a readable position is a session key (an `skey` variable), for example Kab in
  Needham–Schroeder symmetric key.
* A key used only as a key whose name reads as two principals is a long-term key: `Kas` → `(ltk a s)`,
  `Kbb` → `(ltk b b)`.
* `KPa, KSa : is a key pair` gives the public and private key of A.

What the rules cannot decide becomes a **gap**, with a closed list of options:

| Gap | Options | In the corpus |
|---|---|---|
| undeclared identifier (`T1`, `v`, `M`) | principal, nonce, timestamp, data, key | Kerberos, WEP, Kao Chow v.3 |
| unknown function (`RC4`, `C`) | hash, successor, xor | WEP |
| key owner (`Ku`, `Ka`, `Kc`) | `(ltk x y)` for candidate pairs, session | Kerberos, SK3, SmartRight |
| unknown type | as for undeclared | none |
| informal line | `alias NAME = TERM` or `none` | none |

Before an option list goes to the model, symbolic constraints remove options that cannot be right:

* **"key"** is offered only for an identifier that is used as an encryption key somewhere.
* **Function options follow the arity:** successor takes one argument and xor takes two. A function with any other
  argument count can only be a hash, so the rules decide it. Gong's `f1`, `f2`, `f3` and `g` take four arguments
  each, so they never reach the model.
* **Key owners:** the sender of the first message encrypted under the key made that ciphertext, because no one
  could have sent it to them. That principal therefore holds the key, and every candidate pair includes them; the
  question also says so. Pairs that actually exchange messages under the key are listed first.

Across the 44 protocols the rules leave 12 gaps, in 5 protocols. 39 protocols translate with no model call.

### 3. The model fills the gaps (`src/gaps.rs`, `src/llm/`)

For each gap, DeepSeek-R1-Distill-Llama-8B gets:

* the protocol listing;
* the question, and the message lines that use the item;
* the options, with what each means;
* examples from the three few-shot protocols in the report (Needham–Schroeder public key, Needham–Schroeder
  symmetric key and WEP);
* the instruction to end with `ANSWER: <option>`.

It writes a reasoning trace and then an answer. The pipeline keeps the trace for the report, but parses only the
final `ANSWER:` line.

* **Validation.** An answer must name one of the options; a long-term key is accepted in either order, since
  `(ltk a s)` and `(ltk s a)` name the same pair. For an informal line, the parser must accept the rewritten line,
  which may use only declared identifiers.
* **Retry.** A rejected answer is asked again once, with the reason for the rejection.
* **Default.** If there is still no valid answer, or no model, the gap's default option is used. The output's
  header and the report record which gaps the model decided and which got defaults.

The answers go into the type table, so the rest of the translation is the same rules again. Informal lines are
answered first, because their aliases can define identifiers that would otherwise be asked about.

### 4. Role projection (`src/project.rs`)

Each line `A -> B : m` becomes a `send` in A's role and a `recv` in B's. A role sees a message only as far as its
knowledge lets it read:

* **Receive.** The role learns everything reachable through concatenation, encryptions it can decrypt, and xor
  with a known operand, repeating until nothing changes. A part it can neither decrypt nor build itself becomes a
  `mesg` variable (`x1`, `x2`, …). Examples are the ticket `{Kab, A}Kbs` in Needham–Schroeder symmetric key and
  `{Nb}Kas` in Woo–Lam Π3. These variables are what let CPSA find type-flaw attacks.
* **Send.** The role reuses those variables for anything it forwards. A value it doesn't know yet is created at
  that point. A nonce or session key that the role creates and sends in a readable position gets `uniq-orig`.
* **Initial knowledge.** A role starts out knowing all names and numerals, all public keys, its own private and
  long-term keys, anything in an `X knows :` line, and any secret that is never sent readably (Gong's passwords
  inside hashes) if the role uses it.

**Certificate keys.** A public key received inside a certificate is bound to its owner only if the certificate
also names the owner (`{KPb, B}KSs` in Needham–Schroeder). Otherwise the role knows it only as some key, an `akey`
variable, and CPSA decides whose key it can be. SPLICE/AS's message 2, `{AS, C, N1, pk(S)}sk(AS)`, does not name S,
so C's view is `pk-s : akey`. CPSA then finds the public-key substitution attack that SPORE lists.

The projection also applies three CPSA-specific clean-ups, each reported as a warning:

* If a role repeats one exchange with renamed names, only one copy is kept. Needham–Schroeder's key server
  answers A and then B; Listing 2 has a single two-event server role.
* A role that starts by sending back exactly what it received is rejected by CPSA as a listener, so the echo is
  dropped; the adversary can relay a message anyway. SK3's B relays message 5 to its smartcard.
* Unreadable parts are never turned into `mesg` variables when they are used as keys or as xor operands (the xor
  macro turns its operands into keys). CPSA cannot invert a `mesg` variable, so these parts are written out in
  full.

### 5. Output

The output is a `defprotocol` in Listing 2's layout. Roles are named alice, bob and server for A, B and S, and by
the principal's name otherwise. It includes the xor macro from Listing 1 when needed, a comment for every opaque
variable, and a header listing the gap answers. The Z3 checker is then run on it.

## Results on the SPORE corpus

These results come from DeepSeek-R1-Distill-Llama-8B (Q4_K_M) on a Ryzen 7 7730U CPU, with 8 threads and a
512-token reasoning budget, scored against `tests/gold_gaps.json`:

| | |
|---|---|
| protocols translated, Z3 `sat` | 44 / 44 |
| protocols with no gap (rules only) | 39 |
| gaps sent to the model | 12, in 5 protocols |
| model answers matching the reference | 11 / 12 |
| answers needing a retry | 0 |
| time per answer | 57–120 s (reasoning budget reached on 4 of 12) |
| translations that load and run in CPSA 4.4.5 | 44 / 44 |

The miss is SK3's `Kb`, answered `(ltk s a)` where the reference is `(ltk b s)`.

A first run, before the option constraints existed, scored 10 / 16. Three of its six errors came from the pipeline,
not the model:

* the validator rejected the correct `(ltk a s)` because the option was listed as `(ltk s a)`;
* one answer was cut off by a 48-token answer budget;
* "xor" was offered for functions of four arguments.

The constraints and fixes above came from that run.

## Tests

```sh
cargo test --no-default-features                         # 31 tests, no model needed
CPSA_BIN=~/Projects/auto-cpsa/bin/cpsa4 cargo test --no-default-features --test cpsa_load -- --nocapture
```

* `tests/normalize.rs` covers every normalizer repair on the real files, and checks that informal lines are kept,
  not joined.
* `tests/rules.rs` covers the type rules and the constraints on options. It also checks that the rules leave
  exactly the 12 gaps listed in `tests/gold_gaps.json`.
* `tests/translate.rs`:
  * Needham–Schroeder matches Listing 2 event for event, and Lowe's fix adds B's name.
  * Tickets and relayed fields become `mesg` variables; WEP uses the xor macro.
  * A rejected answer is retried and then defaulted; an `ltk` answer is accepted in either order.
  * Informal lines are rewritten and parsed.
  * All 44 protocols pass the Z3 checker, both with the reference answers and with defaults only.
* `tests/cpsa_load.rs` (opt-in) gives every translation a point-of-view skeleton per role and runs CPSA 4 on it.
  All 44 load. With a Bob skeleton, the translated Needham–Schroeder model gives Lowe's attack (Figure 2.2a).

`tests/gold_gaps.json` holds reference answers for the 12 gaps, decided by hand. The tests use them as a
scripted oracle, and they are the key for scoring the model.
