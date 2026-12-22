import Aspa.Spec

/-!
Writes pseudo-random cases with the answers of `Aspa.Spec`, for the replay in
`crates/rpki/tests/aspa_model.rs`. One case per line, `-` for an absent value:

    <neighbor role> <neighbor ASN> <path> <table> <pairs> <direction> <verdict> <hop>

A path is `seq:3,2+set:1`, with the most recently added AS first. A table is
`1:2,3;4:0`, the providers of each customer. The pairs are the neighboring ASes
of the compressed path with `authorized` in both directions, from the origin:
`1>2:P,2>1:N`. A hop is `1>2`.

The neighbor role `unset` is a session without a configured BGP Role. The draft
does not choose its procedure. rustbgpd uses the one for a customer.

Usage: `vectors <seed> <cases> [mutation]`; see `Mutation`.
-/

open Aspa

/-- Changes of the spec that the replay must reject. -/
inductive Mutation
  /-- Always the upstream procedure. -/
  | upstreamOnly
  /-- No neighbor AS check without a role. -/
  | unsetSkipsNeighborCheck
  /-- An empty path is Valid. -/
  | emptyValid
  /-- An RS-client checks the neighbor AS too. -/
  | rsClientChecksNeighbor
  /-- No check of the neighbor AS on a downstream path. -/
  | downstreamSkipsNeighborCheck
  /-- The ASNs of an `AS_SET` count as a sequence. -/
  | setAsSequence
  /-- Consecutive duplicates stay in the path. -/
  | noCompression
  /-- "No Attestation" does not end a minimum ramp. -/
  | unattestedPasses
  /-- "No Attestation" ends a maximum ramp. -/
  | unattestedFails
  /-- The maximum down-ramp is one shorter: N - J. -/
  | shortDownRamp
  /-- The sum of the ramps must be longer than N. -/
  | strictSum
  /-- The down-ramp ends at its minimum index J. -/
  | farDownRamp
  /-- The hop nearest to the neighbor is reported. -/
  | lastHop
  /-- The hop is reported as provider, customer. -/
  | swappedHop
  deriving DecidableEq, Repr

def mutations : List (String × Mutation) :=
  [("upstream-only", .upstreamOnly), ("unset-skips-neighbor-check", .unsetSkipsNeighborCheck),
    ("empty-valid", .emptyValid), ("rs-client-checks-neighbor", .rsClientChecksNeighbor),
    ("downstream-skips-neighbor-check", .downstreamSkipsNeighborCheck),
    ("set-as-sequence", .setAsSequence), ("no-compression", .noCompression),
    ("unattested-passes", .unattestedPasses), ("unattested-fails", .unattestedFails),
    ("short-down-ramp", .shortDownRamp), ("strict-sum", .strictSum),
    ("far-down-ramp", .farDownRamp), ("last-hop", .lastHop), ("swapped-hop", .swappedHop)]

/-- `none` is a session without a role. -/
abbrev Neighbor := Option Relation

def relation (n : Neighbor) : Relation := n.getD .customer

structure Case where
  neighbor : Neighbor
  asn : Asn
  path : List Segment
  records : List (Asn × List Asn)

def Case.table (c : Case) : Table := fun x => (c.records.find? (·.1 = x)).map (·.2)

def spec (c : Case) : Verdict × Option (Asn × Asn) :=
  (verify c.table (relation c.neighbor) c.asn c.path,
    invalidHop c.table (relation c.neighbor) c.asn c.path)

/-- The answer of a changed spec. A mutation of the ramps repeats steps 4 to 6
of the spec with the change. -/
def mutant (m : Mutation) (c : Case) : Verdict × Option (Asn × Asn) :=
  let t := c.table
  let r := relation c.neighbor
  let first := (asns c.path).headD 0
  let p := compressed c.path
  let ramps (max min : Nat) : Verdict × Option (Asn × Asn) :=
    if ¬ wellFormedPath r c.asn c.path then (.invalid, none)
    else if max < p.length then
      (.invalid, (upEnds endsMax t p).min?.map fun i => (as p i, as p (i + 1)))
    else if min < p.length then (.unknown, none)
    else (.valid, none)
  let down := r.direction = .downstream
  match m with
  | .upstreamOnly =>
    if down then spec { c with neighbor := some .customer } else spec c
  | .unsetSkipsNeighborCheck =>
    if c.neighbor = none then spec { c with asn := first } else spec c
  | .emptyValid => if asns c.path = [] then (.valid, none) else spec c
  | .rsClientChecksNeighbor =>
    if r = .routeServer then spec { c with neighbor := some .customer } else spec c
  | .downstreamSkipsNeighborCheck => if down then spec { c with asn := first } else spec c
  | .setAsSequence => spec { c with path := [.sequence (asns c.path)] }
  | .noCompression =>
    let p := (asns c.path).reverse
    if wellFormedPath r c.asn c.path then
      (verifyRamps r.direction t p,
        if verifyRamps r.direction t p = .invalid then
          (upEnds endsMax t p).min?.map fun i => (as p i, as p (i + 1)) else none)
    else (.invalid, none)
  | .unattestedPasses => ramps (Aspa.ramps endsMax r.direction t p) p.length
  | .unattestedFails =>
    ramps (Aspa.ramps endsMin r.direction t p) (Aspa.ramps endsMin r.direction t p)
  | .shortDownRamp =>
    let short (n : Nat) := if down ∧ downRamp endsMax t p < p.length then n - 1 else n
    ramps (short (Aspa.ramps endsMax r.direction t p)) (Aspa.ramps endsMin r.direction t p)
  | .strictSum =>
    let less (n : Nat) := if down ∧ p.length > 1 then n - 1 else n
    ramps (less (Aspa.ramps endsMax r.direction t p)) (less (Aspa.ramps endsMin r.direction t p))
  | .farDownRamp =>
    let far (ends : Auth → Bool) := upRamp ends t p + if down then
      ((downEnds ends t p).min?.map (p.length - · + 1)).getD p.length else 0
    ramps (far endsMax) (far endsMin)
  | .lastHop =>
    let (v, hop) := spec c
    (v, hop.bind fun _ => (upEnds endsMax t p).max?.map fun i => (as p i, as p (i + 1)))
  | .swappedHop =>
    let (v, hop) := spec c
    (v, hop.map fun (x, y) => (y, x))

/-! ## Generation -/

abbrev Gen := StateM StdGen

def below (n : Nat) : Gen Nat := modifyGet fun g => randNat g 0 (n - 1)

def pick [Inhabited α] (l : List α) : Gen α := return l[← below l.length]!

def chance (percent : Nat) : Gen Bool := return (← below 100) < percent

/-- One AS needs four octets. -/
def pool : List Asn := [1, 2, 3, 4, 5, 4200000006]

/-- Each AS on the path mostly gets its neighbors on the path as providers, so
long Valid ramps occur, and otherwise random providers from the same pool. The
percentages differ per case, so that some tables attest everything. -/
def genRecords (order : List Asn) : Gen (List (Asn × List Asn)) := do
  let unattested ← pick [0, 0, 10, 40]
  let honest ← pick [50, 80, 100]
  let mut records := []
  for x in pool do
    if ← chance unattested then continue
    if ← chance 8 then
      records := records ++ [(x, [0])]
      continue
    let mut providers := []
    for y in pool do
      let adjacent := (order.zip (order.drop 1)).any fun (a, b) => (a, b) = (x, y)
      let backward := (order.zip (order.drop 1)).any fun (a, b) => (b, a) = (x, y)
      let listed ← if adjacent then chance honest
        else if backward then chance 45 else chance 25
      if listed ∧ y ≠ x then providers := providers ++ [y]
    records := records ++ [(x, if providers = [] then [99] else providers)]
  return records

/-- Between one and three segments. An empty sequence is malformed, so it does
not occur (RFC 7606 section 7.2). -/
def genSegments (flat : List Asn) : Gen (List Segment) := do
  let mut rest := flat
  let mut segments := []
  for _ in [0:2] do
    if rest.length > 1 ∧ (← chance 25) then
      let n := 1 + (← below (rest.length - 1))
      segments := segments ++ [.sequence (rest.take n)]
      rest := rest.drop n
  if rest ≠ [] then segments := segments ++ [.sequence rest]
  if segments ≠ [] ∧ (← chance 4) then
    let i ← below segments.length
    segments := segments.mapIdx fun j s =>
      if i = j then .set (match s with | .sequence l => l | .set l => l) else s
  return segments

def genCase : Gen Case := do
  let neighbor ← pick [none, some .customer, some .peer, some .rsClient, some .routeServer,
    some .provider, some .provider, some .provider, some .provider, some .provider]
  let size ← pick [2, 3, 4, 5, 6, 6]
  let mut flat := []
  let hops ← if ← chance 2 then pure 0 else pick [1, 2, 3, 3, 4, 4, 5, 6, 7]
  for _ in [0:hops] do
    -- Mostly another AS than the last, so loops occur and most hops count.
    let next ← pick (pool.take size)
    let next ← if flat.head? = some next then pick (pool.take size) else pure next
    flat := next :: flat
    if ← chance 12 then flat := next :: flat
  let origin := (compress flat).reverse
  -- A downstream path turns around: it goes up to an apex and then down, and the
  -- table is made for that shape.
  let records ← if neighbor = some .provider then
      let apex := 1 + (← below (max origin.length 1))
      let up := origin.take apex
      let down := (origin.drop (apex - 1 + (← below 2))).reverse
      let first ← genRecords up
      let second ← genRecords down
      pure (first.map fun (x, s) => if up.contains x ∧ ¬ down.contains x then (x, s)
        else ((second.find? (·.1 = x)).getD (x, s)))
    else genRecords origin
  let asn ← if ← chance 5 then pick pool else pure (flat.headD 1)
  return { neighbor, asn, path := ← genSegments flat, records }

/-! ## Output -/

def list (l : List Asn) : String := ",".intercalate (l.map toString)

def orDash (s : String) : String := if s.isEmpty then "-" else s

def emitCase (m : Option Mutation) : StateT StdGen IO Unit := do
  let c ← modifyGet fun g => genCase.run g
  let segment : Segment → String
    | .sequence l => s!"seq:{list l}"
    | .set l => s!"set:{list l}"
  let p := compressed c.path
  let auth (x y : Asn) := s!"{x}>{y}:" ++ match authorized c.table x y with
    | .providerPlus => "P" | .notProviderPlus => "N" | .noAttestation => "U"
  let pairs := (p.zip (p.drop 1)).flatMap fun (a, b) => [auth a b, auth b a]
  let role := match c.neighbor with
    | none => "unset" | some .customer => "customer" | some .peer => "peer"
    | some .rsClient => "rs-client" | some .routeServer => "route-server"
    | some .provider => "provider"
  let direction := match (relation c.neighbor).direction with
    | .upstream => "upstream" | .downstream => "downstream"
  let (verdict, hop) := match m with | some m => mutant m c | none => spec c
  let verdict := match verdict with
    | .valid => "valid" | .invalid => "invalid" | .unknown => "unknown"
  let hop := match hop with | some (x, y) => s!"{x}>{y}" | none => "-"
  let table := ";".intercalate (c.records.map fun (x, s) => s!"{x}:{list s}")
  IO.println s!"{role} {c.asn} {orDash ("+".intercalate (c.path.map segment))} {orDash table} \
    {orDash (",".intercalate pairs)} {direction} {verdict} {hop}"

def main (args : List String) : IO UInt32 := do
  let usage := do
    IO.eprintln s!"usage: vectors <seed> <cases> [{" | ".intercalate (mutations.map (·.1))}]"
    return 2
  let seed :: cases :: rest := args | usage
  let (some seed, some cases) := (seed.toNat?, cases.toNat?) | usage
  let m ← match rest with
    | [] => pure none
    | [name] => match mutations.lookup name with | some m => pure (some m) | none => return ← usage
    | _ => return ← usage
  let mut g := mkStdGen seed
  for _ in [0:cases] do
    g := (← (emitCase m).run g).2
  return 0
