# Needham-Schroeder Public Key: questions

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

## The attack CPSA found

Shape 1 of *Point of view: bob* shows that this goal fails: Authentication of A to B: whenever B completes its run, A took part, agreeing on who both of them are. These are the honest principals' events, in an order the shape allows. A receive that no listed send matches was delivered by the adversary.

1. s receives message 1, apparently from a-0: (cat a-0 a)
2. a sends message 1 to s-0: (cat a b-0)
3. s sends message 2 to a-0: (enc (pubk a) a (privk s))
4. a receives message 2, apparently from s-0: (enc (pubk b-0) b-0 (privk s-0))
5. a sends message 3 to b-0: (enc na a (pubk b-0))
6. b receives message 3, apparently from a: (enc na a (pubk b))
7. b sends message 4 to s: (cat b a)
8. b receives message 5, apparently from s: (enc (pubk a) a (privk s))
9. b sends message 6 to a: (enc na nb (pubk a))
10. a receives message 6, apparently from b-0: (enc na nb (pubk a))
11. a sends message 7 to b-0: (enc nb (pubk b-0))
12. b receives message 7, apparently from a: (enc nb (pubk b))

## Questions

**Q1 (step).** In the attack, B accepts message 3 (enc na a (pubk b)) as coming from A. Where did it come from?

A. The adversary took a's message 3 to b-0, (enc na a (pubk b-0)), and changed b-0 to b
B. a sent it to b as message 3, exactly as received
C. The adversary replayed s's message 2, (enc (pubk a) a (privk s)), unchanged
D. The adversary made it up from scratch, using only values it chose itself

<details><summary>Answer</summary>

A. No strand sends (enc na a (pubk b)) in that form, so the adversary delivered it (e8). It is a's message 3 (e7), (enc na a (pubk b-0)), with b-0 replaced by b. The adversary can open it because the shape does not assume b-0's key secret: b-0 may be the adversary itself. It carries na, a fresh value of an honest principal, so it was not made up from scratch. This is how the adversary breaks the goal: Authentication of A to B: whenever B completes its run, A took part, agreeing on who both of them are.

*Key from: shape 1 of Point of view: bob: the receive at e9 has no matching send, and its message is e7's with b-0 replaced by b.*

</details>

**Q2 (requirement).** Which requirement does the attack violate, and from whose point of view?

A. Authentication of S to A: whenever A completes its run, S took part, agreeing on who both of them are
B. Authentication of B to A: whenever A completes its run, B took part, agreeing on who both of them are
C. Authentication of S to B: whenever B completes its run, S took part, agreeing on who both of them are
D. Authentication of A to B: whenever B completes its run, A took part, agreeing on who both of them are

<details><summary>Answer</summary>

D. Authentication of A to B: whenever B completes its run, A took part, agreeing on who both of them are (shape 1 (label 2) of Point of view: bob violates it; A's strand has b = b-0 where B's has b = b).

*Key from: goal g3 of the point-of-view analysis.*

</details>

**Q3 (best-fix).** Which change would BEST ensure: Authentication of A to B: whenever B completes its run, A took part, agreeing on who both of them are?

A. Add B's name inside the encryption in message 6
B. Add A's name inside the encryption in message 2
C. Add S's name inside the encryption in message 2
D. Add S's name inside the encryption in message 3

<details><summary>Answer</summary>

A. CPSA re-run on the modified protocol: all 1 shape(s) of Point of view: bob contain a matching alice strand. Each other option was also re-run and still has a violating shape.

*Key from: 12 CPSA re-runs of the bob point of view, one per option.*

</details>

**Q4 (secrecy).** Which of these values can the adversary learn: Na, Nb?

A. Only Na
B. None of them
C. All of them: Na, Nb
D. Only Nb

<details><summary>Answer</summary>

D. Na: Leak check: na has no shape: na cannot leak; Nb: Leak check: nb has a shape (label 4): the listener hears nb.

*Key from: the leak-check runs of CPSA, one per value.*

</details>

**Q5 (definition).** Message 3 is A -> B : {Na, A}KPb. Write the matching events in both roles.

<details><summary>Answer</summary>

In role alice: (send (enc (cat na a) (pubk b)))  
In role bob: (recv (enc (cat na a) (pubk b)))

*Key from: the generated CPSA model.*

</details>

## Fix trials (CPSA re-runs)

| Change | Goal after the change |
|---|---|
| Add A's name inside the encryption in message 2 | fails |
| Add S's name inside the encryption in message 2 | fails |
| Add S's name inside the encryption in message 3 | fails |
| Add B's name inside the encryption in message 3 | fails |
| Add S's name inside the encryption in message 5 | fails |
| Add B's name inside the encryption in message 5 | fails |
| Add A's name inside the encryption in message 6 | fails |
| Add S's name inside the encryption in message 6 | fails |
| Add B's name inside the encryption in message 6 | holds |
| Add A's name inside the encryption in message 7 | fails |
| Add S's name inside the encryption in message 7 | fails |
| Add B's name inside the encryption in message 7 | fails |

<details><summary>The attack with the adversary's steps</summary>

- `e1`: the adversary delivers message 1 to s: (cat a-0 a)
- `e2`: s receives message 1, apparently from a-0: (cat a-0 a)
- `e3`: a sends message 1 to s-0: (cat a b-0)
- `e4`: s sends message 2 to a-0: (enc (pubk a) a (privk s))
- `e5`: the adversary delivers message 2 to a: (enc (pubk b-0) b-0 (privk s-0))
- `e6`: a receives message 2, apparently from s-0: (enc (pubk b-0) b-0 (privk s-0))
- `e7`: a sends message 3 to b-0: (enc na a (pubk b-0))
- `e8`: the adversary delivers message 3 to b: (enc na a (pubk b))
- `e9`: b receives message 3, apparently from a: (enc na a (pubk b))
- `e10`: b sends message 4 to s: (cat b a)
- `e11`: b receives message 5, apparently from s: (enc (pubk a) a (privk s))
- `e12`: b sends message 6 to a: (enc na nb (pubk a))
- `e13`: a receives message 6, apparently from b-0: (enc na nb (pubk a))
- `e14`: a sends message 7 to b-0: (enc nb (pubk b-0))
- `e15`: the adversary delivers message 7 to b: (enc nb (pubk b))
- `e16`: b receives message 7, apparently from a: (enc nb (pubk b))

</details>
