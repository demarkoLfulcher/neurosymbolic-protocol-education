(defprotocol nspk basic (defrole alice (vars (a b s name) (na nb text)) (trace (send (cat a b)) (recv (enc (cat (pubk b) b) (privk s))) (send (enc (cat na a s) (pubk b))) (recv (enc (cat na nb) (pubk a))) (send (enc nb (pubk b)))) (uniq-orig na)) (defrole server (vars (a b s name)) (trace (recv (cat a b)) (send (enc (cat (pubk b) b) (privk s))))) (defrole bob (vars (a s b name) (na nb text)) (trace (recv (enc (cat na a s) (pubk b))) (send (cat b a)) (recv (enc (cat (pubk a) a) (privk s))) (send (enc (cat na nb) (pubk a))) (recv (enc nb (pubk b)))) (uniq-orig nb)))

;; Point of view: bob
(defskeleton nspk
  (vars (a s b name) (na nb text))
  (defstrandmax bob (a a) (s s) (b b) (na na) (nb nb))
  (non-orig (privk a) (privk s) (privk b)))
