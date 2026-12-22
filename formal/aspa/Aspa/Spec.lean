/-!
# ASPA path verification

The verdict for one `AS_PATH`, as draft-ietf-sidrops-aspa-verification-34
states it. Section numbers refer to that draft. `verify` follows the numbered
steps of sections 5.5 and 5.6 and the ramp bounds of section 5.4.
-/

namespace Aspa

abbrev Asn := Nat

/-- An `AS_PATH` segment in the order of the protocol message: the most
recently added AS comes first. -/
inductive Segment | sequence (asns : List Asn) | set (asns : List Asn)
  deriving DecidableEq, Repr

inductive Verdict | valid | invalid | unknown
  deriving DecidableEq, Repr

/-- What the neighbor is to the receiving AS. -/
inductive Relation | customer | peer | rsClient | routeServer | provider
  deriving DecidableEq, Repr

inductive Direction | upstream | downstream
  deriving DecidableEq, Repr

/-- Sections 5.5 and 5.6, first paragraphs: the upstream algorithm applies "when
a route is received from a Customer or Peer, or is received by an RS from an
RS-client, or is received by an RS-client from an RS", and the downstream one
"when a route is received from a Provider". -/
def Relation.direction : Relation → Direction
  | .provider => .downstream
  | _ => .upstream

/-! ## Section 5.3: provider authorization -/

/-- The U-SPAS table: the provider set of each customer AS that has an ASPA. -/
abbrev Table := Asn → Option (List Asn)

inductive Auth | providerPlus | notProviderPlus | noAttestation
  deriving DecidableEq, Repr

/-- Figure 2. -/
def authorized (t : Table) (x y : Asn) : Auth :=
  match t x with
  | none => .noAttestation
  | some spas => if y ∈ spas then .providerPlus else .notProviderPlus

/-- The provider sets that the ASPA profile allows: not empty, without the
customer itself, and AS 0 only on its own. -/
def Table.WellFormed (t : Table) : Prop :=
  ∀ x spas, t x = some spas → spas ≠ [] ∧ x ∉ spas ∧ (0 ∈ spas → spas = [0])

/-! ## Section 5.2: the compressed path -/

/-- Remove consecutive duplicate ASNs. -/
def compress : List Asn → List Asn
  | [] => []
  | [a] => [a]
  | a :: b :: rest => if a = b then compress (b :: rest) else a :: compress (b :: rest)

/-- All ASNs of a path, the most recently added first. -/
def asns (path : List Segment) : List Asn :=
  path.flatMap fun | .sequence s => s | .set s => s

def hasSet (path : List Segment) : Bool :=
  path.any fun | .sequence _ => false | .set _ => true

/-- AS(1), ..., AS(N): the origin first. -/
def compressed (path : List Segment) : List Asn := (compress (asns path)).reverse

/-- AS(i), counted from 1. -/
def as (p : List Asn) (i : Nat) : Asn := p.getD (i - 1) 0

/-! ## Section 5.4: bounds on the ramp lengths

A maximum ramp ends at the first "Not Provider+" and a minimum ramp also at the
first "No Attestation". -/

def endsMax (a : Auth) : Bool := a = .notProviderPlus
def endsMin (a : Auth) : Bool := a = .noAttestation ∨ a = .notProviderPlus

/-- The indexes I with a pair (AS(I), AS(I+1)) at which an up-ramp ends. -/
def upEnds (ends : Auth → Bool) (t : Table) (p : List Asn) : List Nat :=
  (List.range' 1 (p.length - 1)).filter fun i => ends (authorized t (as p i) (as p (i + 1)))

/-- "I, where I is the minimum index for which authorized(AS(I), AS(I+1))
returns" an ending outcome; N "[i]f there is no such I". -/
def upRamp (ends : Auth → Bool) (t : Table) (p : List Asn) : Nat :=
  (upEnds ends t p).min?.getD p.length

/-- The indexes J with a pair (AS(J), AS(J-1)) at which a down-ramp ends. -/
def downEnds (ends : Auth → Bool) (t : Table) (p : List Asn) : List Nat :=
  (List.range' 2 (p.length - 1)).filter fun j => ends (authorized t (as p j) (as p (j - 1)))

/-- "N - J + 1 where J is the maximum index for which authorized(AS(J),
AS(J-1)) returns" an ending outcome; N "[i]f there is no such J". -/
def downRamp (ends : Auth → Bool) (t : Table) (p : List Asn) : Nat :=
  match (downEnds ends t p).max? with
  | some j => p.length - j + 1
  | none => p.length

/-! ## Sections 5.5 and 5.6: the procedures -/

/-- The ramp lengths that count: "max_down_ramp and min_down_ramp are set to 0"
for an upstream path. -/
def ramps (ends : Auth → Bool) (d : Direction) (t : Table) (p : List Asn) : Nat :=
  upRamp ends t p + match d with
    | .upstream => 0
    | .downstream => downRamp ends t p

/-- Steps 4 to 6. -/
def verifyRamps (d : Direction) (t : Table) (p : List Asn) : Verdict :=
  if ramps endsMax d t p < p.length then .invalid
  else if ramps endsMin d t p < p.length then .unknown
  else .valid

/-- Steps 1 to 3 hold: the path is not empty, its most recently added AS is the
neighbor (not checked by an RS-client on a session with an RS), and it has no
`AS_SET`. The order of the three steps does not matter, because each one ends
with "Invalid". -/
def wellFormedPath (r : Relation) (neighbor : Asn) (path : List Segment) : Bool :=
  asns path ≠ [] ∧ (r = .routeServer ∨ (asns path).head? = some neighbor) ∧ ¬ hasSet path

def verify (t : Table) (r : Relation) (neighbor : Asn) (path : List Segment) : Verdict :=
  if wellFormedPath r neighbor path then verifyRamps r.direction t (compressed path)
  else .invalid

/-! ## The reported hop

The draft does not ask for it. rustbgpd reports the pair that ends the maximum
up-ramp when step 4 makes the path Invalid. -/

def invalidHop (t : Table) (r : Relation) (neighbor : Asn) (path : List Segment) :
    Option (Asn × Asn) :=
  let p := compressed path
  if wellFormedPath r neighbor path ∧ verifyRamps r.direction t p = .invalid then
    (upEnds endsMax t p).min?.map fun i => (as p i, as p (i + 1))
  else none

/-! ## The pairwise walk

`verify_upstream_with_context_detailed` in `crates/rpki/src/aspa_verify.rs` does
not compute ramps for an upstream path. It walks the pairs from the origin,
stops at the first "Not Provider+" and remembers a "No Attestation". -/

def walk (t : Table) (unattested : Bool) : List Asn → Verdict × Option (Asn × Asn)
  | customer :: provider :: rest =>
    match authorized t customer provider with
    | .providerPlus => walk t unattested (provider :: rest)
    | .notProviderPlus => (.invalid, some (customer, provider))
    | .noAttestation => walk t true (provider :: rest)
  | _ => (if unattested then .unknown else .valid, none)

end Aspa
