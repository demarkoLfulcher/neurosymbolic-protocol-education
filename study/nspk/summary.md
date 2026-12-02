# Needham-Schroeder Public Key: study summary

## The protocol

```
  A, B, S : Principal
  Na, Nb : Nonce
  KPa, KPb, KPs, KSa, KSb, KSs : Key
  KPa, KSa : is a key pair
  KPb, KSb : is a key pair
  KPs, KSs : is a key pair
  1. A -> S : A, B
  2. S -> A : {KPb, B}KSs
  3. A -> B : {Na, A}KPb
  4. B -> S : B, A
  5. S -> B : {KPa, A}KSs
  6. B -> A : {Na, Nb}KPa
  7. A -> B : {Nb}KPb
```

**Requirements (SPORE).** Mutual authentication of A and B. The nonces Na and Nb must be known only by A and B.

**Claimed attacks (literature).** Man-in-the-middle attack (Lowe 1995): A starts a run with the intruder I, who re-encrypts A's message for B. Message 6 does not name its sender, so A decrypts B's nonce for I. B believes he talks with A, and I learns Nb. (Key-server messages 1, 2, 4 and 5 omitted.) i.3   A    -> I    : {Na, A}KPi ii.3  I(A) -> B    : {Na, A}KPb ii.6  B    -> I(A) : {Na, Nb}KPa i.6   I    -> A    : {Na, Nb}KPa i.7   A    -> I    : {Nb}KPi ii.7  I(A) -> B    : {Nb}KPb

## The CPSA model

The generated model, with its skeletons, is in `nspk.scm`. Translation notes:

- S's messages 4, 5 repeat its first 2 with other names; the server role keeps one copy

## What CPSA found

| Goal | Statement | Verdict |
|---|---|---|
| g1 | Authentication of S to A: whenever A completes its run, S took part, agreeing on who both of them are | **holds** |
| g2 | Authentication of B to A: whenever A completes its run, B took part, agreeing on who both of them are | **holds** |
| g3 | Authentication of A to B: whenever B completes its run, A took part, agreeing on who both of them are | **fails** |
| g4 | Authentication of S to B: whenever B completes its run, S took part, agreeing on who both of them are | **holds** |
| g5 | Secrecy of Na: the adversary never learns the Na that A creates | **holds** |
| g6 | Secrecy of Nb: the adversary never learns the Nb that B creates | **fails** |

## Explanation

**[g1]** Authentication of S to A: HOLDS  
The protocol ensures that whenever A completes its run, S is involved and they agree on their identities. This is supported by the server strands matching in Alice's point of view.

**[g2]** Authentication of B to A: HOLDS  
Similarly, whenever A completes its run, B is involved and they confirm their identities, as shown by matching server strands in Alice's point of view.

**[g3]** Authentication of A to B: FAILS  
The authentication fails because in Bob's point of view, the server strand does not match. Specifically, Alice's b is b-0, while Bob's is b, indicating a potential impersonation. This aligns with a man-in-the-middle attack.

**[g4]** Authentication of S to B: HOLDS  
Whenever B completes its run, S is involved and they agree on their identities, supported by matching server strands in Bob's point of view.

**[g5]** Secrecy of Na: HOLDS  
The nonce Na created by A remains secret as there are no leaks; CPSA analysis shows no shapes where Na could be revealed.

**[g6]** Secrecy of Nb: FAILS  
The nonce Nb created by B is not secure. CPSA analysis indicates a leak, specifically in label 4, where the listener might have heard Nb, indicating it could be intercepted.

## Evidence

- **g1**: all 1 shape(s) of Point of view: alice contain a matching server strand
- **g2**: all 1 shape(s) of Point of view: alice contain a matching bob strand
- **g3**: shape 1 (label 2) of Point of view: bob violates it; A's strand has b = b-0 where B's has b = b
- **g4**: all 1 shape(s) of Point of view: bob contain a matching server strand
- **g5**: Leak check: na has no shape: na cannot leak
- **g6**: Leak check: nb has a shape (label 4): the listener hears nb

## Roles running together

- Combination: alice + server: can complete together (2 shape(s))
- Combination: alice + bob: can complete together (2 shape(s))
- Combination: server + bob: can complete together (2 shape(s))
- Combination: alice + server + bob: can complete together (4 shape(s))

## CPSA runs

| # | Skeleton | Result | Shapes | Seconds | Output |
|---|---|---|---|---|---|
| 1 | Point of view: alice | complete | 1 | 0.1 | [text](cpsa/01-pov-alice.txt), [diagram](cpsa/01-pov-alice.xhtml) |
| 2 | Point of view: server | complete | 1 | 0.0 | [text](cpsa/02-pov-server.txt), [diagram](cpsa/02-pov-server.xhtml) |
| 3 | Point of view: bob | complete | 1 | 0.0 | [text](cpsa/03-pov-bob.txt), [diagram](cpsa/03-pov-bob.xhtml) |
| 4 | Combination: alice + server | complete | 2 | 0.0 | [text](cpsa/04-combo-alice-server.txt), [diagram](cpsa/04-combo-alice-server.xhtml) |
| 5 | Combination: alice + bob | complete | 2 | 0.1 | [text](cpsa/05-combo-alice-bob.txt), [diagram](cpsa/05-combo-alice-bob.xhtml) |
| 6 | Combination: server + bob | complete | 2 | 0.0 | [text](cpsa/06-combo-server-bob.txt), [diagram](cpsa/06-combo-server-bob.xhtml) |
| 7 | Combination: alice + server + bob | complete | 4 | 0.1 | [text](cpsa/07-combo-alice-server-bob.txt), [diagram](cpsa/07-combo-alice-server-bob.xhtml) |
| 8 | Leak check: na | complete | 0 | 0.0 | [text](cpsa/08-leak-na.txt), [diagram](cpsa/08-leak-na.xhtml) |
| 9 | Leak check: nb | complete | 1 | 0.0 | [text](cpsa/09-leak-nb.txt), [diagram](cpsa/09-leak-nb.xhtml) |
