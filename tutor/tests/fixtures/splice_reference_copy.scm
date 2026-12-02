;; SPLICE/AS
;; Translated from SPORE notation by spore2cpsa.
(defprotocol spliceas basic
  (defrole c
    ;; pk-s = pk(S) as C receives it: the certificate does not name the owner, so it is just some key
    (vars (c s as name) (n1 t l n2 text) (pk-s akey))
    (trace
      (send (cat c s n1))
      (recv (cat as (enc (cat as c n1 pk-s) (privk as))))
      (send (cat c s (enc (cat c t l (enc n2 pk-s)) (privk c))))
      (recv (cat s c (enc (cat s (cat n2 "1")) (pubk c)))))
    (uniq-orig n1 n2))
  (defrole as
    (vars (c s as name) (n1 text))
    (trace
      (recv (cat c s n1))
      (send (cat as (enc (cat as c n1 (pubk s)) (privk as))))))
  (defrole server
    ;; pk-c = pk(C) as S receives it: the certificate does not name the owner, so it is just some key
    (vars (c s as name) (t l n2 n3 text) (pk-c akey))
    (trace
      (recv (cat c s (enc (cat c t l (enc n2 (pubk s))) (privk c))))
      (send (cat s c n3))
      (recv (cat as (enc (cat as s n3 pk-c) (privk as))))
      (send (cat s c (enc (cat s (cat n2 "1")) pk-c))))
    (uniq-orig n3)))

