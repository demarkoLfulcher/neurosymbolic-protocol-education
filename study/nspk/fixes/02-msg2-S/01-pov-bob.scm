(defprotocol nspk basic (defrole alice (vars (a b s name) (na nb text)) (trace (send (cat a b)) (recv (enc (cat (pubk b) b s) (privk s))) (send (enc (cat na a) (pubk b))) (recv (enc (cat na nb) (pubk a))) (send (enc nb (pubk b)))) (uniq-orig na)) (defrole server (vars (a b s name)) (trace (recv (cat a b)) (send (enc (cat (pubk b) b s) (privk s))) (recv (cat b a)) (send (enc (cat (pubk a) a) (privk s))))) (defrole bob (vars (a b s name) (na nb text)) (trace (recv (enc (cat na a) (pubk b))) (send (cat b a)) (recv (enc (cat (pubk a) a) (privk s))) (send (enc (cat na nb) (pubk a))) (recv (enc nb (pubk b)))) (uniq-orig nb)))

;; Point of view: bob
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))
  (non-orig (privk a) (privk b) (privk s)))
