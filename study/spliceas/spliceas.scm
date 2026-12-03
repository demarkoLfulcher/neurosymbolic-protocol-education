;; SPLICE/AS
;; Translated from SPORE notation by cpsa-tutor.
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

;; Point of view: c
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 text) (pk-s akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (non-orig (privk c) (privk s) (privk as)))

;; Point of view: as
(defskeleton spliceas
  (vars (c s as name) (n1 text))
  (defstrandmax as (c c) (s s) (as as) (n1 n1))
  (non-orig (privk c) (privk s) (privk as)))

;; Point of view: server
(defskeleton spliceas
  (vars (c s as name) (t l n2 n3 text) (pk-c akey))
  (defstrandmax server (c c) (s s) (as as) (t t) (l l) (n2 n2) (n3 n3) (pk-c pk-c))
  (non-orig (privk c) (privk s) (privk as)))

;; Combination: c + as
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 text) (pk-s akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (defstrandmax as (c c) (s s) (as as) (n1 n1))
  (non-orig (privk c) (privk s) (privk as)))

;; Combination: c + server
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 n3 text) (pk-s pk-c akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (defstrandmax server (c c) (s s) (as as) (t t) (l l) (n2 n2) (n3 n3) (pk-c pk-c))
  (non-orig (privk c) (privk s) (privk as)))

;; Combination: as + server
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 n3 text) (pk-c akey))
  (defstrandmax as (c c) (s s) (as as) (n1 n1))
  (defstrandmax server (c c) (s s) (as as) (t t) (l l) (n2 n2) (n3 n3) (pk-c pk-c))
  (non-orig (privk c) (privk s) (privk as)))

;; Combination: c + as + server
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 n3 text) (pk-s pk-c akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (defstrandmax as (c c) (s s) (as as) (n1 n1))
  (defstrandmax server (c c) (s s) (as as) (t t) (l l) (n2 n2) (n3 n3) (pk-c pk-c))
  (non-orig (privk c) (privk s) (privk as)))

;; Leak check: n1
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 text) (pk-s akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (deflistener n1)
  (non-orig (privk c) (privk s) (privk as)))

;; Leak check: n2
(defskeleton spliceas
  (vars (c s as name) (n1 t l n2 text) (pk-s akey))
  (defstrandmax c (c c) (s s) (as as) (n1 n1) (t t) (l l) (n2 n2) (pk-s pk-s))
  (deflistener n2)
  (non-orig (privk c) (privk s) (privk as)))

;; Leak check: n3
(defskeleton spliceas
  (vars (c s as name) (t l n2 n3 text) (pk-c akey))
  (defstrandmax server (c c) (s s) (as as) (t t) (l l) (n2 n2) (n3 n3) (pk-c pk-c))
  (deflistener n3)
  (non-orig (privk c) (privk s) (privk as)))
