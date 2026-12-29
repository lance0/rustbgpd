/-!
# Route-server control communities

Which client of a route server receives a route that carries control communities
(RFC 7947 section 2.3.2), with how many prepends, and what the client then sees.
The rules come from the table and the evaluation ladder in
`docs/cookbook/route-server.md`. `RS` is the AS number of the route server and
`PEER` that of the client that would receive the route.
-/

namespace RsControl

/-- A 32-bit AS number, compared as a whole number. -/
abbrev Asn := Nat

/-- A standard community (RFC 1997) `admin:value`. Each half has 16 bits, so an
AS number of 65536 or more has no standard form. -/
structure Standard where
  admin : Fin 65536
  value : Fin 65536
  deriving DecidableEq, Repr

/-- A large community (RFC 8092) `admin:function:target`. -/
structure Large where
  admin : Asn
  function : Nat
  target : Nat
  deriving DecidableEq, Repr

/-- What a member asks for. No client has AS 0 (RFC 7607), so a request that
names AS 0 concerns nobody. -/
inductive Request
  | deny (peer : Asn)
  | denyAll
  | announce (peer : Asn)
  | prepend (count : Nat) (peer : Asn)
  | prependAll (count : Nat)
  deriving DecidableEq, Repr

/-- `0:PEER`, `0:RS` and `RS:PEER`. `0:RS` asks for "announce to no one" and, for
a client in the AS of the route server, also reads as `0:PEER`. -/
def Standard.requests (rs : Asn) (c : Standard) : List Request :=
  (if c.admin.val = 0 then [.deny c.value] else []) ++
  (if c.admin.val = 0 ∧ c.value.val = rs then [.denyAll] else []) ++
  (if c.admin.val = rs then [.announce c.value] else [])

/-- `RS:0:PEER`, `RS:0:0`, `RS:1:PEER`, `RS:101|102|103:PEER` and
`RS:101|102|103:0`. -/
def Large.requests (rs : Asn) (c : Large) : List Request :=
  if c.admin ≠ rs then [] else
  match c.function, c.target with
  | 0, 0 => [.denyAll]
  | 0, peer => [.deny peer]
  | 1, peer => [.announce peer]
  | 101, 0 => [.prependAll 1]
  | 102, 0 => [.prependAll 2]
  | 103, 0 => [.prependAll 3]
  | 101, peer => [.prepend 1 peer]
  | 102, peer => [.prepend 2 peer]
  | 103, peer => [.prepend 3 peer]
  | _, _ => []

/-- The communities of one route. -/
structure Tags where
  standard : List Standard
  large : List Large
  deriving DecidableEq, Repr

/-- Standard and large forms compose. -/
def Tags.requests (rs : Asn) (t : Tags) : List Request :=
  t.standard.flatMap (Standard.requests rs) ++ t.large.flatMap (Large.requests rs)

/-- "A target-specific 'do not announce' always suppresses; otherwise 'announce
to no one' suppresses unless a target-specific 'announce to' overrides it;
otherwise the route is announced." -/
def announced (rq : List Request) (peer : Asn) : Bool :=
  if .deny peer ∈ rq then false
  else if .denyAll ∈ rq then .announce peer ∈ rq
  else true

/-- "The largest target-specific count wins; only when no target-specific prepend
exists does the largest global target-zero count apply." -/
def prepends (rq : List Request) (peer : Asn) : Nat :=
  let largest (request : Nat → Request) := [3, 2, 1].find? fun n => request n ∈ rq
  (largest (.prepend · peer) <|> largest .prependAll).getD 0

/-- The decision for one client: `none` is no route, `some n` is the route with
`n` prepends. -/
def verdict (rs : Asn) (t : Tags) (peer : Asn) : Option Nat :=
  if announced (t.requests rs) peer then some (prepends (t.requests rs) peer) else none

/-- "Standard communities administered by `0` or `RS` (the `0xFFFF____`
well-known space is never touched)". -/
def Standard.scrubbed (rs : Asn) (c : Standard) : Bool :=
  c.admin.val ≠ 65535 ∧ (c.admin.val = 0 ∨ c.admin.val = rs)

/-- "Large communities `RS:{0,1,101,102,103}:*`". -/
def Large.scrubbed (rs : Asn) (c : Large) : Bool :=
  c.admin = rs ∧ c.function ∈ [0, 1, 101, 102, 103]

def Tags.scrub (rs : Asn) (t : Tags) : Tags where
  standard := t.standard.filter fun c => ¬ c.scrubbed rs
  large := t.large.filter fun c => ¬ c.scrubbed rs

/-- What is sent. `path` is the route after export policy, starting with the
leading `AS_SEQUENCE` (the announcing member first when export policy adds no
prepend), because the route server does not insert its own AS number.
`memberAsn` is the announcing member's leftmost ASN from before export policy,
or `none` when no prepend applies (an empty path or an `AS_SET` first segment). -/
structure Route where
  path : List Asn
  tags : Tags
  memberAsn : Option Asn
  deriving DecidableEq, Repr

/-- "Control prepends repeat the announcing member's leftmost ASN from before
export policy. Those copies come first, followed by any explicit export-policy
prepend and then the original path." -/
def prependMember (n : Nat) (member : Option Asn) (path : List Asn) : List Asn :=
  match member with
  | none => path
  | some asn => List.replicate n asn ++ path

/-- What one client receives. `rs` is `none` on a session with
`rs_control_communities` off. The tags of the member's route decide, before
export policy; `staged` is that route after export policy, and its `memberAsn`
is the announcing ASN from before export policy. -/
def deliver (rs : Option Asn) (peer : Asn) (received : Tags) (staged : Route) : Option Route :=
  match rs with
  | none => some staged
  | some rs => (verdict rs received peer).map fun n =>
    { path := prependMember n staged.memberAsn staged.path, tags := staged.tags.scrub rs,
      memberAsn := staged.memberAsn }

end RsControl
