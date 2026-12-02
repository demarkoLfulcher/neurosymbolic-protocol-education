;; Needham-Schroeder symmetric key. The initiator forwards a ticket it
;; cannot read, so the ticket is a mesg variable (report, Table 2.2);
;; succ(Nb) is modelled as (cat nb "1").
(herald "Needham-Schroeder symmetric key" (check-nonces))

(defprotocol nssk basic
  (defrole init
    (vars (a b s name) (na nb text) (kab skey) (tkt mesg))
    (trace
      (send (cat a b na))
      (recv (enc na b kab tkt (ltk a s)))
      (send tkt)
      (recv (enc nb kab))
      (send (enc nb "1" kab)))
    (uniq-orig na))
  (defrole resp
    (vars (a b s name) (nb text) (kab skey))
    (trace
      (recv (enc kab a (ltk b s)))
      (send (enc nb kab))
      (recv (enc nb "1" kab)))
    (uniq-orig nb))
  (defrole serv
    (vars (a b s name) (na text) (kab skey))
    (trace
      (recv (cat a b na))
      (send (enc na b kab (enc kab a (ltk b s)) (ltk a s))))
    (uniq-orig kab)))

(defskeleton nssk
  (vars (a b s name) (na nb text) (kab skey) (tkt mesg))
  (defstrandmax init (a a) (b b) (s s) (na na) (nb nb) (kab kab) (tkt tkt))
  (non-orig (ltk a s) (ltk b s)))

(defskeleton nssk
  (vars (a b s name) (nb text) (kab skey))
  (defstrandmax resp (a a) (b b) (s s) (nb nb) (kab kab))
  (non-orig (ltk a s) (ltk b s)))

;; Leak check: kab
(defskeleton nssk
  (vars (a b s name) (na text) (kab skey))
  (defstrandmax serv (a a) (b b) (s s) (na na) (kab kab))
  (deflistener kab)
  (non-orig (ltk a s) (ltk b s)))
