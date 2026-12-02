;; Woo-Lam Pi3. The responder relays {Nb}Kas without reading it, so it is a
;; mesg variable, which is what lets CPSA find the type-flaw attack.
(herald "Woo-Lam Pi3" (check-nonces))

(defprotocol woolam basic
  (defrole init
    (vars (a b s name) (nb text))
    (trace
      (send a)
      (recv nb)
      (send (enc nb (ltk a s)))))
  (defrole resp
    (vars (a b s name) (nb text) (x mesg))
    (trace
      (recv a)
      (send nb)
      (recv x)
      (send (enc a x (ltk b s)))
      (recv (enc nb (ltk b s))))
    (uniq-orig nb))
  (defrole serv
    (vars (a b s name) (nb text))
    (trace
      (recv (enc a (enc nb (ltk a s)) (ltk b s)))
      (send (enc nb (ltk b s))))))

(defskeleton woolam
  (vars (a b s name) (nb text) (x mesg))
  (defstrandmax resp (a a) (b b) (s s) (nb nb) (x x))
  (non-orig (ltk a s) (ltk b s)))
