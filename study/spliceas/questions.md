# SPLICE/AS: questions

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

## The attack CPSA found

Shape 1 of *Point of view: c* shows that this goal fails: Authentication of AS to C: whenever C completes its run, AS took part, agreeing on who both of them are. These are the honest principals' events, in an order the shape allows. A receive that no listed send matches was delivered by the adversary.

1. c sends message 1 to as: (cat c s n1)
2. as receives message 1, apparently from c: (cat c s-0 n1)
3. as sends message 2 to c: (cat as (enc as c n1 (pubk s-0) (privk as)))
4. c receives message 2, apparently from as: (cat as (enc as c n1 (pubk s-0) (privk as)))
5. c sends message 3 to s: (cat c s (enc c t l (enc n2 (pubk s-0)) (privk c)))
6. c receives message 6, apparently from s: (cat s c (enc s n2 "1" (pubk c)))

## Questions

**Q1 (step).** In the attack, AS accepts message 1 (cat c s-0 n1) as coming from C. Where did it come from?

A. The adversary took c's message 1 to as, (cat c s n1), and changed s to s-0
B. c sent it to as as message 1, exactly as received
C. The adversary replayed as's message 2, (cat as (enc as c n1 (pubk s-0) (privk as))), unchanged
D. The adversary made it up from scratch, using only values it chose itself

<details><summary>Answer</summary>

A. No strand sends (cat c s-0 n1) in that form, so the adversary delivered it (e2). It is c's message 1 (e1), (cat c s n1), with s replaced by s-0. It carries n1, a fresh value of an honest principal, so it was not made up from scratch. This is how the adversary breaks the goal: Authentication of AS to C: whenever C completes its run, AS took part, agreeing on who both of them are.

*Key from: shape 1 of Point of view: c: the receive at e3 has no matching send, and its message is e1's with s replaced by s-0.*

</details>

**Q2 (requirement).** Which requirement does the attack violate, and from whose point of view?

A. Authentication of AS to C: whenever C completes its run, AS took part, agreeing on who both of them are
B. Authentication of C to S: whenever S completes its run, C took part, agreeing on who both of them are
C. Authentication of AS to S: whenever S completes its run, AS took part, agreeing on who both of them are

<details><summary>Answer</summary>

A. Authentication of AS to C: whenever C completes its run, AS took part, agreeing on who both of them are (shape 1 (label 1) of Point of view: c violates it; C's key pk-s, which C takes to be s's, is (pubk s-0)).

*Key from: goal g1 of the point-of-view analysis.*

</details>

**Q3 (best-fix).** Which change would BEST ensure: Authentication of AS to C: whenever C completes its run, AS took part, agreeing on who both of them are?

A. Add AS's name inside the encryption in message 3
B. Add S's name inside the encryption in message 3
C. Add S's name inside the encryption in message 2
D. Add C's name inside the encryption in message 5

<details><summary>Answer</summary>

C. CPSA re-run on the modified protocol: all 3 shape(s) of Point of view: c contain a matching as strand. Each other option was also re-run and still has a violating shape.

*Key from: 6 CPSA re-runs of the c point of view, one per option.*

</details>

**Q4 (secrecy).** Can the adversary learn N2?

A. Yes: an adversary listening on the network can learn N2
B. No: N2 stays secret

<details><summary>Answer</summary>

A. N2: Leak check: n2 has a shape (label 2): the listener hears n2.

*Key from: the leak-check runs of CPSA.*

</details>

**Q5 (definition).** Message 1 is C -> AS : C, S, N1. Write the matching events in both roles.

<details><summary>Answer</summary>

In role c: (send (cat c s n1))  
In role as: (recv (cat c s n1))

*Key from: the generated CPSA model.*

</details>

## Fix trials (CPSA re-runs)

| Change | Goal after the change |
|---|---|
| Add S's name inside the encryption in message 2 | holds |
| Add AS's name inside the encryption in message 3 | fails |
| Add S's name inside the encryption in message 3 | fails |
| Add C's name inside the encryption in message 5 | fails |
| Add C's name inside the encryption in message 6 | fails |
| Add AS's name inside the encryption in message 6 | fails |

<details><summary>The attack with the adversary's steps</summary>

- `e1`: c sends message 1 to as: (cat c s n1)
- `e2`: the adversary delivers message 1 to as: (cat c s-0 n1)
- `e3`: as receives message 1, apparently from c: (cat c s-0 n1)
- `e4`: as sends message 2 to c: (cat as (enc as c n1 (pubk s-0) (privk as)))
- `e5`: c receives message 2, apparently from as: (cat as (enc as c n1 (pubk s-0) (privk as)))
- `e6`: c sends message 3 to s: (cat c s (enc c t l (enc n2 (pubk s-0)) (privk c)))
- `e7`: the adversary delivers message 6 to c: (cat s c (enc s n2 "1" (pubk c)))
- `e8`: c receives message 6, apparently from s: (cat s c (enc s n2 "1" (pubk c)))

</details>
