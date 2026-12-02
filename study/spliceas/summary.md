# SPLICE/AS: study summary

## The protocol

```
  S, C, AS : principal
  N1, N2, N3 : nonce
  T : timestamp
  L : lifetime
  pk, sk : principal -> key (keypair)
  1. C -> AS : C, S, N1
  2. AS -> C : AS, {AS, C, N1, pk(S)}sk(AS)
  3. C -> S : C, S, {C, T, L, {N2}pk(S)}sk(C)
  4. S -> AS : S, C, N3
  5. AS -> S : AS, {AS, S, N3, pk(C)}sk(AS)
  6. S -> C : S, C, {S, inc(N2)}pk(C)
```

**Requirements (SPORE).** Mutual authentication of client C and server S. N2 must be known only by C and S. Each party must obtain the authentic public key of the other from AS.

**Claimed attacks (literature).** Public key substitution attack (Hwang, Chen 1995): message 2 does not name S, so the intruder changes S to I in message 1 and C receives pk(I) believing it is pk(S). C then encrypts N2 for I, who impersonates S. 1.    C    -> I(AS): C, S, N1 1'.   I(C) -> AS   : C, I, N1 2.    AS   -> C    : AS, {AS, C, N1, pk(I)}sk(AS) The same flaw in message 5 (C not named) lets the intruder make S use pk(I) as C's key.

## The CPSA model

The generated model, with its skeletons, is in `spliceas.scm`. Translation notes:

- AS's messages 4, 5 repeat its first 2 with other names; the as role keeps one copy

- In role `c`, `pk-s` stands for pk(S) as C receives it. The certificate does not name the key's owner, so the model lets CPSA decide whose key it is.
- In role `server`, `pk-c` stands for pk(C) as S receives it. The certificate does not name the key's owner, so the model lets CPSA decide whose key it is.

## What CPSA found

| Goal | Statement | Verdict |
|---|---|---|
| g1 | Authentication of AS to C: whenever C completes its run, AS took part, agreeing on who both of them are | **fails** |
| g2 | Authentication of S to C: whenever C completes its run, S took part, agreeing on who both of them are | **fails** |
| g3 | Authentication of C to S: whenever S completes its run, C took part, agreeing on who both of them are | **fails** |
| g4 | Authentication of AS to S: whenever S completes its run, AS took part, agreeing on who both of them are | **fails** |
| g5 | Secrecy of N2: the adversary never learns the N2 that C creates | **fails** |

## Explanation

**[g1]** Authentication of AS to C: fails. The evidence indicates that in shape 1 (label 1) from C's point of view, authentication fails. C incorrectly uses S's public key as their own, and there's no server strand, meaning AS didn't authenticate with C. This aligns with the public key substitution attack where the intruder impersonates S, allowing them to use S's key.

**[g2]** Authentication of S to C: fails. Shape 1 (label 1) from C's POV shows violation. C uses S's key, and no server strand exists, so S didn't authenticate with C. This is the same attack as

**[g3]** Authentication of C to S: fails. Shape 1 (label 2) from the server's POV shows violation. S uses C's public key, and C's strand shows S as S-0, while S's own S is different. This suggests the intruder can impersonate S and C.

**[g4]** Authentication of AS to S: fails. Shape 1 (label 2) from the server's POV indicates violation. AS's authentication attempt fails, and S's key is misused, showing AS can't properly authenticate S. This is linked to the same impersonation attack.

**[g5]** Secrecy of N2: fails. The evidence shows a leak where N2 is heard by the adversary. This indicates the intruder can learn N2, which should be known only by C and S.

## Evidence

- **g1**: shape 1 (label 1) of Point of view: c violates it; C's key pk-s, which C takes to be s's, is (pubk s-0)
- **g2**: shape 1 (label 1) of Point of view: c violates it; C's key pk-s, which C takes to be s's, is (pubk s-0); there is no server strand: C completes its run without S taking part
- **g3**: shape 1 (label 2) of Point of view: server violates it; S's key pk-c, which S takes to be c's, is (pubk s-1); C's strand has s = s-0 where S's has s = s
- **g4**: shape 1 (label 2) of Point of view: server violates it; S's key pk-c, which S takes to be c's, is (pubk s-1); AS's strand has s = s-1 where S's has s = s
- **g5**: Leak check: n2 has a shape (label 2): the listener hears n2

## Roles running together

- Combination: c + as: can complete together (4 shape(s))
- Combination: c + server: can complete together (4 shape(s))
- Combination: as + server: can complete together (2 shape(s))
- Combination: c + as + server: can complete together (8 shape(s))

## CPSA runs

| # | Skeleton | Result | Shapes | Seconds | Output |
|---|---|---|---|---|---|
| 1 | Point of view: c | complete | 1 | 0.0 | [text](cpsa/01-pov-c.txt), [diagram](cpsa/01-pov-c.xhtml) |
| 2 | Point of view: as | complete | 1 | 0.0 | [text](cpsa/02-pov-as.txt), [diagram](cpsa/02-pov-as.xhtml) |
| 3 | Point of view: server | complete | 1 | 0.0 | [text](cpsa/03-pov-server.txt), [diagram](cpsa/03-pov-server.xhtml) |
| 4 | Combination: c + as | complete | 4 | 0.1 | [text](cpsa/04-combo-c-as.txt), [diagram](cpsa/04-combo-c-as.xhtml) |
| 5 | Combination: c + server | complete | 4 | 0.1 | [text](cpsa/05-combo-c-server.txt), [diagram](cpsa/05-combo-c-server.xhtml) |
| 6 | Combination: as + server | complete | 2 | 0.1 | [text](cpsa/06-combo-as-server.txt), [diagram](cpsa/06-combo-as-server.xhtml) |
| 7 | Combination: c + as + server | complete | 8 | 0.3 | [text](cpsa/07-combo-c-as-server.txt), [diagram](cpsa/07-combo-c-as-server.xhtml) |
| 8 | Leak check: n1 | complete | 1 | 0.0 | [text](cpsa/08-leak-n1.txt), [diagram](cpsa/08-leak-n1.xhtml) |
| 9 | Leak check: n2 | complete | 1 | 0.0 | [text](cpsa/09-leak-n2.txt), [diagram](cpsa/09-leak-n2.xhtml) |
| 10 | Leak check: n3 | complete | 1 | 0.0 | [text](cpsa/10-leak-n3.txt), [diagram](cpsa/10-leak-n3.xhtml) |
