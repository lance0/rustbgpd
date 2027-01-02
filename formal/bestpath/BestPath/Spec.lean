/-!
# Best-path selection

The order in which `rustbgpd-rib` ranks the candidate routes of one prefix, for
IPv4/IPv6 unicast, VPN and labeled unicast. `Route.key` maps each decision step
to a key; the lower key wins, and the first step whose keys differ decides.
-/

namespace BestPath

inductive Family | unicast | vpn | labeled
  deriving DecidableEq, Repr

inductive Kind | ebgp | ibgp | «local»
  deriving DecidableEq, Repr

inductive Origin | igp | egp | incomplete
  deriving DecidableEq, Repr

inductive Rpki | valid | notFound | invalid
  deriving DecidableEq, Repr

inductive Aspa | valid | unknown | invalid
  deriving DecidableEq, Repr

/-- An `AS_PATH` segment. Selection reads only its number of ASNs. -/
inductive Segment | sequence (asns : Nat) | set (asns : Nat)
  deriving DecidableEq, Repr

/-- The transport address of a neighbor, and the interface name (as bytes) that
scopes a link-local address. -/
structure Endpoint where
  v6 : Bool
  addr : Nat
  interface : Option (List Nat)
  deriving DecidableEq, Repr

/-- The inputs of selection. `none` is an absent attribute. -/
structure Route where
  /-- The neighbor's identity in the RIB. Selection reads it only after the
  endpoint and path identifier tie. -/
  handle : Nat
  endpoint : Endpoint
  pathId : Nat
  kind : Kind
  routerId : Nat
  stale : Bool
  llgrStale : Bool
  llgrCommunity : Bool
  rpki : Rpki
  aspa : Aspa
  localPref : Option Nat
  asPath : Option (List Segment)
  origin : Option Origin
  med : Option Nat
  originatorId : Option Nat
  clusterList : Option Nat
  /-- Interior cost from a configured vantage to the next hop (RFC 9107). -/
  cost : Option Nat
  /-- False when the route carries only unusable SRv6 service SIDs (RFC 9252). -/
  srv6Usable : Bool
  /-- A local route for a prefix in `[[networks]]`; see `listed`. -/
  listed : Bool
  deriving DecidableEq, Repr

namespace Route

/-- A route that `[[networks]]` originates has the reserved path identifier,
which injection refuses. -/
def configured (r : Route) : Bool :=
  r.kind = .local && r.pathId = 4294967295

/-- A path is least preferred when this speaker holds it LLGR-stale or when it
carries the received `LLGR_STALE` community (RFC 9494 sections 4.3, 4.4).
The ordinary GR-stale flag tracks retention and appears in diagnostics and
metrics. It affects neither rank nor the LLGR export gate. -/
def leastPreferred (r : Route) : Bool :=
  r.llgrStale || r.llgrCommunity

/-- Least-preferred paths rank below every other path; all other paths share
the normal tier, including ordinary GR-stale paths. -/
def leastPreferredTier (r : Route) : Nat :=
  if r.leastPreferred then 1 else 0

/-- An `AS_SET` counts as one AS (RFC 4271 section 9.1.2.2). -/
def asPathLen (r : Route) : Nat :=
  ((r.asPath.getD []).map fun | .sequence n => n | .set _ => 1).sum

/-- `ORIGINATOR_ID` replaces the neighbor's BGP Identifier (RFC 4456 section 9).
A locally originated route has no identifier. -/
def identifier (r : Route) : Option Nat :=
  if r.kind = .local then none else some (r.originatorId.getD r.routerId)

/-- What a received path replaces or withdraws in the Adj-RIB-In. -/
def id (r : Route) : Nat × Nat := (r.handle, r.pathId)

end Route

inductive Step
  | configured | leastPreferred | rpki | aspa | localPref | asPath | origin | med | ebgp
  | orrCost | identifier | clusterList | peer | pathId | handle
  deriving DecidableEq, Repr

/-- Keys compare lexicographically, so `[]` is below every other key. -/
abbrev Key := List Int

def Endpoint.key (e : Endpoint) : Key :=
  (if e.v6 then 1 else 0) :: (e.addr : Int) ::
    match e.interface with
    | none => []
    | some name => 0 :: name.map Int.ofNat

def Route.key (r : Route) : Step → Key
  | .configured => [if r.listed then 0 else 1]
  | .leastPreferred => [r.leastPreferredTier]
  | .rpki => [match r.rpki with | .valid => 0 | .notFound => 1 | .invalid => 2]
  | .aspa => [match r.aspa with | .valid | .unknown => 0 | .invalid => 1]
  | .localPref => [-(r.localPref.getD 100 : Nat)]
  | .asPath => [r.asPathLen]
  | .origin => [match r.origin.getD .incomplete with | .igp => 0 | .egp => 1 | .incomplete => 2]
  -- Between any two routes, whatever their neighboring AS.
  | .med => [(r.med.getD 0 : Nat)]
  -- A locally originated route counts as iBGP here.
  | .ebgp => [if r.kind = .ebgp then 0 else 1]
  -- An unknown cost is least preferred (RFC 9107 section 3.1).
  | .orrCost => match r.cost with | some c => [0, c] | none => [1]
  -- A locally originated route comes first.
  | .identifier => match r.identifier with | some i => [i] | none => []
  | .clusterList => [(r.clusterList.getD 0 : Nat)]
  -- IPv4 before IPv6, numeric address, unscoped first, interface name bytewise.
  | .peer => r.endpoint.key
  | .pathId => [r.pathId]
  -- Two live handles of one endpoint, after the endpoint and path identifier.
  | .handle => [r.handle]

/-- The decision order. `validation` is `[rpki] rank_by_validation`, off unless
the operator sets it. `orr` is true only when ranking for a route-reflector
client with a resolved `orr_vantage`. Only unicast has configured networks. -/
def order (f : Family) (validation orr : Bool) : List Step :=
  (if f = .unicast then [.configured] else []) ++ [.leastPreferred] ++
    (if f = .unicast ∧ validation then [.rpki, .aspa] else []) ++
    [.localPref, .asPath, .origin, .med, .ebgp] ++
    (if orr then [.orrCost] else []) ++
    [.identifier, .clusterList, .peer, .pathId, .handle]

/-- `lt` when `a` is preferred over `b`. -/
def cmp : List Step → Route → Route → Ordering
  | [], _, _ => .eq
  | s :: ss, a, b => (compare (a.key s) (b.key s)).then (cmp ss a b)

/-- Labeled unicast has no SRv6 service encoding, so nothing is filtered. -/
def eligible (f : Family) (r : Route) : Bool := f = .labeled || r.srv6Usable

/-- Mark the local routes of a prefix while `[[networks]]` originates it. -/
def mark (candidates : List Route) : List Route :=
  candidates.map fun r => { r with listed := r.kind = .local && candidates.any (·.configured) }

/-- The first minimum, as `Iterator::min_by` returns it. -/
def best (ss : List Step) : List Route → Option Route
  | [] => none
  | r :: rs => some (rs.foldl (fun b r => if cmp ss r b = .lt then r else b) r)

/-- One received UPDATE for one prefix: withdrawals first, then announcements. -/
structure Update where
  withdraw : List (Nat × Nat)
  announce : List Route

def Update.touches (u : Update) (id : Nat × Nat) : Prop :=
  id ∈ u.withdraw ∨ id ∈ u.announce.map Route.id

instance (u : Update) (id : Nat × Nat) : Decidable (u.touches id) :=
  inferInstanceAs (Decidable (_ ∨ _))

/-- The candidates after an UPDATE, oldest arrival first. -/
def Update.apply (u : Update) (l : List Route) : List Route :=
  l.filter (fun r => ¬ u.touches r.id) ++ u.announce

/-- The stored-best shortcut: `stored` is kept unless the best challenger is
strictly better. -/
def challenge (ss : List Step) (stored : Route) (challengers : List Route) : Route :=
  match best ss challengers with
  | some c => if cmp ss c stored = .lt then c else stored
  | none => stored

end BestPath
