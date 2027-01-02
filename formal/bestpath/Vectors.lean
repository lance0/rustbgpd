import BestPath.Spec

/-!
Writes pseudo-random cases with the answers of `BestPath.Spec`, for the replay in
`crates/rib/src/manager/tests/bestpath_model.rs`. One record per line:

    peer <handle> <4|6> <address> <interface|->
    case <number> <family> <rank_by_validation>
    route <handle> <pathId> <kind> <routerId> <stale> <llgrStale> <llgrCommunity>
          <rpki> <aspa> <localPref> <asPath> <origin> <med> <originatorId>
          <clusterList> <cost> <srv6Usable> <listed>
    pair <i> <j> <orr> <ordering> <reason>
    update <withdrawn> <announced> <every best route>
    select <candidates in order> <first best route>

Routes are named by their position in the case; `-` is an absent value.

Usage: `vectors <seed> <cases> [swap:<n> | arrival | ranking]`. `swap` exchanges
decision steps n and n+1; `arrival` replaces the final tie-break with arrival
order; `ranking` answers each case with the other setting of `rank_by_validation`.
-/

open BestPath

deriving instance Inhabited for Kind, Rpki, Aspa, Endpoint

structure Mutation where
  swap : Option Nat := none
  arrival : Bool := false
  ranking : Bool := false

def Mutation.order (m : Mutation) (f : Family) (validation orr : Bool) : List Step :=
  -- `swap` counts in the longest order, so a step has one number everywhere.
  let all := BestPath.order .unicast true true
  let all := match m.swap with
    | some n => match all[n]?, all[n + 1]? with
      | some a, some b => (all.set n b).set (n + 1) a
      | _, _ => all
    | none => all
  let all := if m.arrival then all.filter (fun s => s ≠ .peer ∧ s ≠ .pathId ∧ s ≠ .handle) else all
  all.filter (· ∈ BestPath.order f (validation ^^ m.ranking) orr)

/-- The code `rbgp` prints for the deciding step. -/
def reason (steps : List Step) (a b : Route) : String :=
  match steps.find? (fun s => compare (a.key s) (b.key s) ≠ .eq) with
  | some .configured => "configured_network"
  | some .leastPreferred =>
    let loser := if a.leastPreferredTier < b.leastPreferredTier then b else a
    if loser.leastPreferredTier = 1 ∧ ¬ loser.llgrStale then "llgr_stale_community" else "stale_preference"
  | some .rpki => "rpki_preference"
  | some .aspa => "aspa_preference"
  | some .localPref => "higher_local_pref"
  | some .asPath => "shorter_as_path"
  | some .origin => "lower_origin"
  | some .med => "lower_med"
  | some .ebgp => "ebgp_over_ibgp"
  | some .orrCost => "orr_interior_cost"
  | some .identifier =>
    if [a, b].all fun r => r.kind ≠ .local ∧ r.originatorId.isSome then "lower_originator_id"
    else "lower_bgp_identifier"
  | some .clusterList => "shorter_cluster_list"
  | some .peer | some .handle => "lower_peer_address"
  | some .pathId | none => "lower_path_id"

/-! ## Generation -/

abbrev Gen := StateM StdGen

def below (n : Nat) : Gen Nat := modifyGet fun g => randNat g 0 (n - 1)

def pick [Inhabited α] (l : List α) : Gen α := return l[← below l.length]!

def chance (percent : Nat) : Gen Bool := return (← below 100) < percent

/-- Endpoints that differ in one part each. Handles 3 and 4 share one: a
superseded session and its successor. Handle 0 originates local routes. -/
def endpoints : List Endpoint :=
  let v4 (a b c d : Nat) := (((a * 256 + b) * 256 + c) * 256 + d)
  let linkLocal := 0xfe80 * 2 ^ 112 + 1
  let name (s : String) := some (s.toUTF8.toList.map UInt8.toNat)
  [⟨false, 0, none⟩, ⟨false, v4 10 0 0 9, none⟩, ⟨false, v4 10 0 0 10, none⟩,
    ⟨false, v4 192 0 2 1, none⟩, ⟨false, v4 192 0 2 1, none⟩,
    ⟨true, 1, none⟩, ⟨true, linkLocal, none⟩, ⟨true, linkLocal, name "Eth9"⟩,
    ⟨true, linkLocal, name "eth1"⟩, ⟨true, linkLocal, name "eth10"⟩, ⟨true, linkLocal, name "eth2"⟩]

/-- A route with every attribute absent. -/
instance : Inhabited Route where
  default := {
    handle := 0, endpoint := ⟨false, 0, none⟩, pathId := 0, kind := .local, routerId := 0
    stale := false, llgrStale := false, llgrCommunity := false, rpki := .notFound, aspa := .unknown
    localPref := none, asPath := none, origin := none, med := none, originatorId := none
    clusterList := none, cost := none, srv6Usable := true, listed := false }

/-- Redraw one attribute from a small set that mixes absent values with their
defaults and with other spellings of the same rank. -/
def redraw (r : Route) : Gen Route := do
  match ← below 12 with
  | 0 =>
    let (stale, llgrStale) ← pick [(false, false), (true, false), (false, true), (true, true)]
    return { r with stale, llgrStale }
  | 1 => return { r with llgrCommunity := ← pick [false, true] }
  | 2 => return { r with rpki := ← pick [.valid, .notFound, .invalid] }
  | 3 => return { r with aspa := ← pick [.valid, .unknown, .invalid] }
  | 4 => return { r with localPref := ← pick [none, some 100, some 0, some 200] }
  | 5 => return { r with asPath := ← pick [none, some [], some [.sequence 1], some [.set 3],
      some [.sequence 2], some [.sequence 1, .set 2]] }
  | 6 => return { r with origin := ← pick [none, some .igp, some .egp, some .incomplete] }
  | 7 => return { r with med := ← pick [none, some 0, some 5, some 4294967295] }
  | 8 => return { r with originatorId := ← pick [none, some 1, some 2, some 4294967295] }
  | 9 => return { r with clusterList := ← pick [none, some 1, some 2] }
  | 10 => return { r with cost := ← pick [none, some 0, some 10] }
  | _ => return { r with srv6Usable := ← chance 50 }

structure Session where
  handle : Nat
  kind : Kind
  routerId : Nat
  deriving Inhabited

/-- Clear what a session of this type cannot deliver. -/
def Session.send (s : Session) (pathId : Nat) (r : Route) : Route :=
  let r := { r with
    handle := s.handle, endpoint := endpoints[s.handle]!, pathId
    kind := s.kind, routerId := s.routerId }
  let r := if s.kind = .ibgp then r else { r with originatorId := none, clusterList := none }
  let r := if s.kind = .ebgp then r else { r with aspa := .unknown }
  if s.kind = .local then { r with stale := false, llgrStale := false } else r

/-- Several routes that start from one route and each redraw a few attributes. -/
def genRoutes (f : Family) : Gen (List Route) := do
  let mut sessions : Array Session := #[]
  for _ in [0:← pick [2, 3, 4]] do
    -- VPN and labeled unicast have no locally originated routes.
    let handle ← if f = .unicast ∧ (← chance 15) then pure 0 else pick (List.range' 1 10)
    unless sessions.any (·.handle = handle) do
      let kind ← if handle = 0 then pure .local else pick [.ebgp, .ibgp, .ibgp]
      sessions := sessions.push
        { handle, kind, routerId := ← if handle = 0 then pure 0 else pick [1, 1, 2] }
  -- Half the cases put both handles of the shared endpoint in play. Selection
  -- orders them by the handle after the path identifier.
  if let some s := sessions.find? (·.handle = 3) then
    if ← chance 50 then
      sessions := (sessions.filter (·.handle ≠ 4)).push { s with handle := 4 }
  let mut base := default
  for _ in [0:4] do base ← redraw base
  let mut routes := []
  for _ in [0:3 + (← below 5)] do
    let mut r := base
    for _ in [0:← pick [0, 1, 2, 2, 3]] do r ← redraw r
    let s := sessions[← below sessions.size]!
    -- A local route is configured or injected by its path identifier.
    let pathId ← if s.kind = .local then pick [0, 1, 4294967295] else pick [0, 1, 2]
    routes := routes ++ [s.send pathId r]
  return mark routes

/-- One UPDATE from one neighbor. A path can be both withdrawn and announced. -/
def genUpdate (pool : List Route) : Gen (List Nat × List Nat) := do
  let sender := pool[← below pool.length]!.handle
  let mut withdraw := []
  let mut announce := []
  for (r, i) in pool.zipIdx do
    if r.handle = sender then
      if ← chance 25 then withdraw := withdraw ++ [i]
      if (← chance 50) ∧ announce.all (fun j => pool[j]!.pathId ≠ r.pathId) then
        announce := announce ++ [i]
  return (withdraw, announce)

/-! ## Output -/

def opt (show_ : α → String) (o : Option α) : String := o.elim "-" show_

def bit (b : Bool) : String := if b then "1" else "0"

def list (l : List Nat) : String := if l.isEmpty then "-" else ",".intercalate (l.map toString)

def ctor [Repr α] (a : α) : String := ((reprStr a).splitOn ".").getLast!

def segments (l : List Segment) : String :=
  if l.isEmpty then "empty" else
    "+".intercalate (l.map fun | .sequence n => s!"seq{n}" | .set n => s!"set{n}")

def routeLine (r : Route) : String :=
  " ".intercalate ["route", toString r.handle, toString r.pathId, ctor r.kind, toString r.routerId,
    bit r.stale, bit r.llgrStale, bit r.llgrCommunity, ctor r.rpki, ctor r.aspa,
    opt toString r.localPref, opt segments r.asPath, opt ctor r.origin, opt toString r.med,
    opt toString r.originatorId, opt toString r.clusterList, opt toString r.cost, bit r.srv6Usable,
    bit r.listed]

def emitCase (m : Mutation) (number : Nat) : StateT StdGen IO Unit := do
  let run {α} (g : Gen α) : StateT StdGen IO α := modifyGet (g.run ·)
  let f := #[Family.unicast, .vpn, .labeled][number % 3]'(by simp; omega)
  -- Each family alternates between the two settings.
  let validation := number / 3 % 2 = 0
  let pool ← run (genRoutes f)
  let line (s : String) : StateT StdGen IO Unit := do (← IO.getStdout).putStrLn s
  line s!"case {number} {ctor f} {bit validation}"
  for r in pool do line (routeLine r)
  for (a, i) in pool.zipIdx do
    for (b, j) in pool.zipIdx do
      if i < j then
        for orr in [false, true] do
          let steps := m.order f validation orr
          line s!"pair {i} {j} {bit orr} {ctor (cmp steps a b)} {reason steps a b}"
  let steps := m.order f validation false
  -- The table holds positions, so equal routes in a case stay apart.
  let route (i : Nat) := pool[i]!
  let bests (table : List Nat) : List Nat :=
    let live := (table.zip (mark (table.map route))).filter (eligible f ·.2)
    match best steps (live.map (·.2)) with
    | none => []
    | some b => (live.filter fun r => cmp steps r.2 b = .eq).map (·.1)
  let mut table := []
  for _ in [0:2 + (← run (below 7))] do
    let (withdraw, announce) ← run (genUpdate pool)
    let u : Update := { withdraw := withdraw.map (route · |>.id), announce := announce.map route }
    table := table.filter (fun i => ¬ u.touches (route i).id) ++ announce
    let expected := bests table
    let expected := if m.arrival then expected.take 1 else expected
    line s!"update {list withdraw} {list announce} {list expected}"
  for order in [table, table.reverse] do
    line s!"select {list order} {opt toString (bests order).head?}"

def main (args : List String) : IO UInt32 := do
  let some (seed, cases, m) := (match args with
    | [s, c] => return (← s.toNat?, ← c.toNat?, {})
    | [s, c, "arrival"] => return (← s.toNat?, ← c.toNat?, { arrival := true })
    | [s, c, "ranking"] => return (← s.toNat?, ← c.toNat?, { ranking := true })
    | [s, c, mutation] => do
      let n ← (← mutation.dropPrefix? "swap:").toNat?
      guard (n + 1 < (BestPath.order .unicast true true).length)
      return (← s.toNat?, ← c.toNat?, { swap := some n })
    | _ => none : Option (Nat × Nat × Mutation))
    | IO.eprintln "usage: vectors <seed> <cases> [swap:<n> | arrival | ranking]"; return 2
  for (e, handle) in endpoints.zipIdx do
    let interface := e.interface.map fun name => String.fromUTF8! ⟨(name.map Nat.toUInt8).toArray⟩
    IO.println s!"peer {handle} {if e.v6 then 6 else 4} {e.addr} {opt id interface}"
  let mut g := mkStdGen seed
  for number in [0:cases] do
    g := (← (emitCase m number).run g).2
  return 0
