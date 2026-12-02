# cpsa-z3-checker

The Z3 checker from the project report (§2.4.4), in Rust. Before `cpsa` runs, it checks a CPSA model, whether
generated or written by a student, for sort, declaration and skeleton errors. Each error is explained by a minimal Z3
unsat core.

Z3 never decides whether a protocol is secure. That remains CPSA's job.

```
$ cpsa-z3check model my_nspk.scm
Z3: unsat. 1 error(s), 0 warning(s); 3 role(s), 9 skeleton(s), 271 constraints, 5 solver calls.
error: Role bob, event 4: (enc (cat na nb) a) uses the name a as a key
    Did you mean (pubk a)? Names are public, so the adversary could decrypt this.
```

## Building

The crate links the system Z3 library (Z3 4.8 or newer; tested with 4.16). On Arch, install it with `pacman -S z3`;
on Debian or Ubuntu, `apt install libz3-dev`.

```sh
cargo build --release
cargo test
```

Without a system Z3, build with `--features prebuilt-z3`, which downloads a Z3 release, or with
`--features bundled-z3`, which compiles Z3 from source and needs cmake and a C++ compiler.

## Usage

```
cpsa-z3check model <file.scm> [--profile course|cpsa] [--json] [--cores]
```

* `--profile course` (the default) enforces the report's rules. `--profile cpsa` reports only what CPSA itself
  rejects.
* `--cores` prints the unsat core behind each error. `--json` prints machine-readable output for the rest of the
  pipeline.
* Exit status: 0 means no errors, 1 means errors were found, 2 means bad usage or unreadable input.

As a library: `check_model(src, Profile::Course) -> Report`. The S-expression reader and loader (`sexpr`, `load`) are
also used by the tutor to read CPSA's shapes.

## What is checked

| Check | Rule | Course | CPSA |
|---|---|---|---|
| sort | `pubk`, `privk`, `ltk`, `bltk` take names; `invk` takes an akey | ✓ | ✓ |
| sort | `uniq-orig`, `uniq-gen`, `pen-non-orig` take atoms (name, text, data, skey, akey) | ✓ | ✓ |
| sort | channels (`(send ch m)`, `conf`, `auth`) are `chan` | ✓ | ✓ |
| course | the key of an `enc` is not a name or tag | ✓ | |
| course / sort | `non-orig` takes keys (skey, akey); CPSA accepts any atom | keys | atoms |
| declaration | every variable used is declared, with one sort | ✓ | ✓ |
| skeleton | each binding `(v t)` names a variable of the role, and `t` has `v`'s sort, or `v` is `mesg` | ✓ | ✓ |
| skeleton | `1 ≤ height ≤ length of the role's trace`; `precedes` nodes exist | ✓ | ✓ |
| origination | a role's `uniq-orig` originates in its trace; a role's `non-orig` is never carried; `mesg` variables are acquired | ✓ | ✓ |
| syntax | well-formed forms, known operators, protocols and roles; `defmacro` (including `^` splicing) is expanded | ✓ | ✓ |

Protocols that use features outside the basic algebra (Diffie–Hellman, state events, `lang` signatures) are
reported as unsupported and skipped. They are not checked partially.

## The algorithms

### 1. Model check: constraints with tracked labels

The model is turned into a list of **constraints** (`src/constraints.rs`). Each constraint is one of two kinds:

* A **fact** is something the author stated: a declaration `(na text)`, a strand height, a role's trace length, a
  skeleton's strand count.
* A **requirement** is something a use demands: the argument of `pubk` is a name, the key of `enc` is not a name,
  a binding's sorts agree, and so on.

**Encoding** (`src/solver.rs`). CPSA's sorts become a Z3 enumeration sort
`CpsaSort = {name, text, data, skey, akey, mesg, tag, chan, locn}`. Every variable `v` of every scope (each role and
each skeleton is its own scope) gets a constant `sort(v) : CpsaSort` and a Boolean `declared(v)`. Heights and strand
counts are integers. The sort of a compound term is fixed by its constructor: `(cat …)`, `(enc …)` and `(hash …)`
are `mesg`; `(pubk a)` is `akey`; `(ltk a b)` is `skey`; `"str"` is `tag`. Each constraint `cᵢ` gets a fresh Boolean
label `tᵢ`, and the solver receives `tᵢ ⇒ cᵢ`. For the mock-up error, the relevant constraints are:

```
fact  t₁ ⇒ declared(bob.a) ∧ sort(bob.a) = name            ; (vars (a b s name) ...)
need  t₂ ⇒ sort(bob.a) = name                              ; (pubk a) in event 3
need  t₃ ⇒ sort(bob.a) ∉ {name, tag}                       ; (enc (cat na nb) a) in event 4
```

**Core-guided error enumeration.** A single unsat answer would report only one error. To report every error, each
with its own explanation, the checker loops:

1. `check(active labels)`. If the result is sat, stop. A well-formed model needs exactly one solver call.
2. Take Z3's unsat core: a set of labels whose constraints cannot all hold.
3. **Prefer facts.** Add every active fact that mentions a symbol in the core. Without this step, Z3 can return
   `{t₂, t₃}` and blame the conflict on the other use of `a`, when the declaration `t₁` is the clearer cause.
4. **Minimize by deletion.** Remove each member in turn, requirements first and then facts. If the rest is still
   unsat, leave the member out. The result is a *minimal* unsat core: every member is needed for the conflict. Here
   the result is `{t₁, t₃}`.
5. **Explain** the core. Its single requirement chooses the message template, and its facts supply the details
   ("a is declared name"). A core with no requirement is a pair of contradictory declarations. A core with several
   requirements and no fact is an undeclared variable whose uses disagree.
6. **Retract** the core's requirements from the active set (or, for a core made only of facts, its latest fact), and
   go back to step 1.

Every round removes at least one constraint, so the loop terminates. A model with *k* independent errors costs about
*k* × (1 + core size) solver calls on a small problem. In the tests a check takes milliseconds.

**Sort inference for undeclared variables.** Once the loop stops, the remaining constraints are satisfiable. For each
undeclared variable `v`, the checker asks Z3, sort by sort, whether `sort(v) = s` is consistent with every requirement
that is still active. The result becomes the hint, for example `Add (nb text) to the vars. Its uses only allow a text
value.` In that example, `(uniq-orig nb)` excludes `mesg`, and the skeletons bind bob's `nb` to a text variable, so
Z3 proves that only `text` fits. When several sorts fit, the preference order is `text, name, …`, or `skey, akey, …`
if `v` is used as a key.

### 2. Origination: no solver needed

`src/origination.rs` mirrors CPSA's `roleWellFormed`. These are properties of a single trace: is the first event
that *carries* `t` (reaches it through `cat` and through encryption plaintexts) a send or a receive? There is
nothing to solve, so they are computed directly:

* A role's `uniq-orig t` must originate: the first event that carries `t` is a send.
* A role's `non-orig t` must not be carried by any event.
* A `mesg` variable must be *acquired*: its first occurrence is in a receive, at a carried position. This catches a
  forwarded ticket written as a variable that the role sends before receiving it.
* An annotation on a value the trace never uses is a warning, because CPSA drops it silently.

## Tests

```sh
cargo test                       # 41 tests
CPSA_TST_DIR=/path/to/cpsa-4.4.5/tst cargo test --test cpsa_corpus -- --nocapture
```

* `tests/model_checks.rs`: the reference models pass in both profiles; the report's mock-up error is reproduced word
  for word with a two-element core; several errors in one file are all reported; macros; JSON output.
* `tests/seeded_errors.rs`: 25 seeded student mistakes (sorts, declarations, annotations, origination, skeletons,
  syntax), each checked for its check type, location, message and hint. This is the report's evaluation of "whether
  Z3 catches seeded errors in student-style models".
* `src/solver.rs` unit tests: core enumeration, minimality, retraction and the preference for declarations.
* `tests/cpsa_corpus.rs` (opt-in): against CPSA 4.4.5's own test suite, all 105 basic-algebra inputs pass in the
  `cpsa` profile (no false positives), and the other 24 are reported as unsupported.

Fixtures in `tests/fixtures/`: Needham–Schroeder public key (Listing 2 of the report, with the generator's 9
skeletons), Lowe's fix, Needham–Schroeder symmetric key (a forwarded `mesg` ticket), Woo–Lam Π₃ and WEP (the
`xor` macro).

## Limits

* Basic algebra only.
* Sorts are checked, not meaning. `(na name)` for a nonce passes, because CPSA accepts it.
* Skeleton-level origination (for example, a `uniq-orig` that originates on two strands) is left to CPSA.
