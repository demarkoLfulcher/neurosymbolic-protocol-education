(defprotocol spliceas basic (defrole c (vars (c s as name) (n1 t l n2 text) (pk-s akey)) (trace (send (cat c s n1)) (recv (cat as (enc (cat as c n1 pk-s) (privk as)))) (send (cat c s (enc (cat c t l (enc n2 pk-s)) (privk c)))) (recv (cat s c (enc (cat s (cat n2 "1")) (pubk c))))) (uniq-orig n1 n2)) (defrole as (vars (c s as name) (n1 text)) (trace (recv (cat c s n1)) (send (cat as (enc (cat as c n1 (pubk s)) (privk as)))))) (defrole server (vars (c s as name) (t l n2 n3 text) (pk-c akey)) (trace (recv (cat c s (enc (cat c t l (enc n2 (pubk s))) (privk c)))) (send (cat s c n3)) (recv (cat as (enc (cat as s n3 pk-c) (privk as)))) (send (cat s c (enc (cat s (cat n2 "1")) pk-c)))) (uniq-orig n3)))

;; Combination: c + as + server
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 n3 text) (pk-s pk-c akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (defstrandmax as (c c) (s s) (as as) (n1 n1))
  (defstrandmax server (c c) (s s) (as as) (t t) (l l) (n2 n2) (n3 n3) (pk-c pk-c))
  (non-orig (privk c) (privk s) (privk as)))
