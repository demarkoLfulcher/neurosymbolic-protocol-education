(defprotocol spliceas basic
  (defrole c
        (vars (c s as name) (n1 t l n2 text))
    (trace
      (send (cat c s n1))
      (recv (cat as (enc (cat as c n1 (pubk s)) (privk as))))
      (send (cat c s (enc (cat c t l (enc n2 (pubk s))) (privk c))))
      (recv (cat s c (enc (cat s (cat n2 "1")) (pubk c)))))
    (uniq-orig n1 n2))
  (defrole as
    (vars (c s as name) (n1 text))
    (trace
      (recv (cat c s n1))
      (send (cat as (enc (cat as c n1 (pubk s)) (privk as))))))
  (defrole server
        (vars (c s as name) (t l n2 n3 text))
    (trace
      (recv (cat c s (enc (cat c t l (enc n2 (pubk s))) (privk c))))
      (send (cat s c n3))
      (recv (cat as (enc (cat as s n3 (pubk c)) (privk as))))
      (send (cat s c (enc (cat s (cat n2 "1")) (pubk c)))))
    (uniq-orig n3)))

