;; WEP, with exclusive-or modelled by the macro in the report (Listing 1).
(herald "WEP" (check-nonces))

(defmacro (xor a b)
  (cat (enc a b) (enc b a)))

(defprotocol wep basic
  (defrole init
    (vars (a b name) (v m text))
    (trace
      (send (cat v (xor (cat m (hash m)) (hash v (ltk a b))))))
    (uniq-orig v m))
  (defrole resp
    (vars (a b name) (v m text))
    (trace
      (recv (cat v (xor (cat m (hash m)) (hash v (ltk a b))))))))

;; Leak check: m
(defskeleton wep
  (vars (a b name) (v m text))
  (defstrandmax init (a a) (b b) (v v) (m m))
  (deflistener m)
  (non-orig (ltk a b)))
