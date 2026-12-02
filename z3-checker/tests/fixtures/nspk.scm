;; Needham-Schroeder public key with key-server messages (report, Listing 2),
;; with the skeletons the skeleton generator adds (report, Section 2.4.3).
(herald "Needham-Schroeder public key" (check-nonces))

(defprotocol nspk basic
  (defrole alice
    (vars (a b s name) (na nb text))
    (trace
      (send (cat a b))
      (recv (enc (cat (pubk b) b) (privk s)))
      (send (enc (cat na a) (pubk b)))
      (recv (enc (cat na nb) (pubk a)))
      (send (enc nb (pubk b))))
    (uniq-orig na))
  (defrole bob
    (vars (a b s name) (na nb text))
    (trace
      (recv (enc (cat na a) (pubk b)))
      (send (cat b a))
      (recv (enc (cat (pubk a) a) (privk s)))
      (send (enc (cat na nb) (pubk a)))
      (recv (enc nb (pubk b))))
    (uniq-orig nb))
  (defrole server
    (vars (a b s name))
    (trace
      (recv (cat a b))
      (send (enc (cat (pubk b) b) (privk s))))))

;; Point of view: alice
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax alice (a a) (b b) (s s) (na na) (nb nb))
  (non-orig (privk a) (privk b) (privk s)))

;; Point of view: bob
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))
  (non-orig (privk a) (privk b) (privk s)))

;; Point of view: server
(defskeleton nspk
  (vars (a b s name))
  (defstrandmax server (a a) (b b) (s s))
  (non-orig (privk s)))

;; Combination: alice + bob
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax alice (a a) (b b) (s s) (na na) (nb nb))
  (defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))
  (non-orig (privk a) (privk b) (privk s)))

;; Combination: alice + server
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax alice (a a) (b b) (s s) (na na) (nb nb))
  (defstrandmax server (a a) (b b) (s s))
  (non-orig (privk a) (privk b) (privk s)))

;; Combination: bob + server
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))
  (defstrandmax server (a b) (b a) (s s))
  (non-orig (privk a) (privk b) (privk s)))

;; Combination: alice + bob + server
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax alice (a a) (b b) (s s) (na na) (nb nb))
  (defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))
  (defstrandmax server (a a) (b b) (s s))
  (non-orig (privk a) (privk b) (privk s)))

;; Leak check: na
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax alice (a a) (b b) (s s) (na na) (nb nb))
  (deflistener na)
  (non-orig (privk a) (privk b) (privk s)))

;; Leak check: nb
(defskeleton nspk
  (vars (a b s name) (na nb text))
  (defstrandmax bob (a a) (b b) (s s) (na na) (nb nb))
  (deflistener nb)
  (non-orig (privk a) (privk b) (privk s)))
