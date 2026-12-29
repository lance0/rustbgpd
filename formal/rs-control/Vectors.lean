import RsControl.Spec

/-!
Writes cases with the answers of `RsControl.Spec`, for the replay in
`crates/rib/src/manager/tests/rs_control_model.rs`. One case per line:

    <on> <rs> <peer> <received standard> <received large>
      <staged path> <staged standard> <staged large>
      <prepends> <sent path> <sent standard> <sent large>

`-` is an empty list, and four times `x` at the end is no route. `on` is 0 for a
session with `rs_control_communities` off.

First come every combination of the six suppression tags and every combination
of the six prepend tags for one client, then pseudo-random cases.

Usage: `vectors <seed> <random cases> [<mutation>]`, see `mutate`.
-/

open RsControl

structure Case where
  on : Bool := true
  rs : Asn
  peer : Asn
  received : Tags
  staged : Route

/-! ## Generation -/

/-- The sublists of a list, each in the order of the list. -/
def subsets : List α → List (List α)
  | [] => [[]]
  | a :: rest => subsets rest ++ (subsets rest).map (a :: ·)

def exhaustive : List Case :=
  let case (received : Tags) : Case :=
    { rs := 65000, peer := 65001, received,
      staged := ⟨[64510, 64511], received, some 64510⟩ }
  let standard : List Standard := [⟨0, 65001⟩, ⟨0, 65000⟩, ⟨65000, 65001⟩]
  let large : List Large := [⟨65000, 0, 65001⟩, ⟨65000, 0, 0⟩, ⟨65000, 1, 65001⟩]
  -- The largest count is neither first nor last.
  let prepends : List Large := [102, 103, 101].flatMap fun f => [⟨65000, f, 65001⟩, ⟨65000, f, 0⟩]
  ((subsets standard).flatMap fun s => (subsets large).map fun l => case ⟨s, l⟩) ++
    (subsets prepends).map fun l => case ⟨[], l⟩

abbrev Gen := StateM StdGen

def below (n : Nat) : Gen Nat := modifyGet fun g => randNat g 0 (n - 1)

def pick [Inhabited α] (l : List α) : Gen α := return l[← below l.length]!

def chance (percent : Nat) : Gen Bool := return (← below 100) < percent

def several (most : Nat) (g : Gen α) : Gen (List α) := do
  (List.replicate (← below (most + 1)) ()).mapM fun _ => g

def half (n : Nat) : Fin 65536 := Fin.ofNat 65536 n

def genStandard (rs peer : Asn) : Gen Standard :=
  return ⟨half (← pick [0, 0, 0, rs, rs, 65535, 64999]),
    half (← pick [peer, peer, rs, rs, 0, 65001, 65002, 65535, 65281])⟩

def genLarge (rs peer : Asn) : Gen Large :=
  return ⟨← pick [rs, rs, rs, rs, rs, rs, rs % 65536, 0, 64999],
    ← pick [0, 0, 1, 1, 101, 102, 103, 2, 100, 104, 1000],
    ← pick [peer, peer, peer, 0, 0, peer % 65536, rs, 65001, 65002]⟩

/-- Few draws from few values, so that tags repeat and contradict each other. -/
def genTags (rs peer : Asn) : Gen Tags := do
  let standard ← several 3 (genStandard rs peer)
  let large ← several 4 (genLarge rs peer)
  let twice ← chance 15
  return ⟨if twice then standard ++ standard else standard, if twice then large ++ large else large⟩

/-- The pairs `n` and `n + 65536` have the same low 16 bits. -/
def genCase : Gen Case := do
  let rs ← pick [65000, 65000, 65000, 1, 65535, 130536, 4200000000, 4294967295]
  let peer ← pick [65001, 65001, 65002, 130537, 1, 65535, 65536, 23456, 4200000001, 4294967295,
    rs, rs % 65536, rs + 65536 - rs / 65536 * 65536]
  let received ← genTags rs peer
  -- Export policy keeps the tags, or removes and adds some.
  let tags ← if ← chance 60 then pure received else do
    let added ← genTags rs peer
    pure ⟨received.standard.drop 1 ++ added.standard, received.large.drop 1 ++ added.large⟩
  let path ← pick [[64510], [64510, 64511], [4200000010, 64511], [64510, 64510, 65536], []]
  -- Vectors have no policy prepend. `export_prepend_order` checks the combination.
  return { on := ← chance 95, rs, peer := max peer 1, received, staged := ⟨path, tags, path.head?⟩ }

/-! ## Changed specs -/

/-- `deliver` with one rule changed. Each change must disagree with Rust. -/
def mutate (mutation : Option String) (c : Case) : Option (Nat × Route) :=
  let run (rs peer : Asn) (tags : Tags) : Option (Nat × Route) := do
    let route ← deliver (if c.on then some rs else none) peer tags c.staged
    return (if c.on then prepends (tags.requests rs) peer else 0, route)
  let spec := run c.rs c.peer c.received
  if ¬ c.on ∧ mutation ≠ some "ignore-off" then spec else
  let rq := c.received.requests c.rs
  match mutation with
  -- "Announce to" beats "do not announce" for the same client.
  | some "announce-wins" =>
    if .announce c.peer ∈ rq then
      run c.rs c.peer ⟨c.received.standard.filter (·.admin ≠ 0), c.received.large.filter (·.function ≠ 0)⟩
    else spec
  -- A 4-byte client answers to its low 16 bits.
  | some "truncated-client" =>
    if ⟨0, half c.peer⟩ ∈ c.received.standard then none else spec
  -- A 4-byte route server answers to its low 16 bits.
  | some "truncated-route-server" =>
    if ⟨0, half c.rs⟩ ∈ c.received.standard then
      run c.rs c.peer { c.received with large := ⟨c.rs, 0, 0⟩ :: c.received.large }
    else spec
  -- No standard form at all with a 4-byte route server, so that `0:PEER`
  -- does nothing there.
  | some "standard-needs-2-byte-route-server" =>
    if c.rs < 65536 then spec else run c.rs c.peer { c.received with standard := [] }
  -- The count for every client competes with the client's own: the largest applies.
  | some "largest-count" => spec.map fun (_, route) =>
    let n := max (prepends rq c.peer) (prepends rq 0)
    let n := ([3, 2, 1].find? (.prependAll · ∈ rq)).elim n (max n ·)
    (n, { route with path := prependMember n c.staged.memberAsn c.staged.path })
  -- The tags after export policy decide.
  | some "staged-tags-decide" => run c.rs c.peer c.staged.tags
  | some "tags-stay" => spec.map fun (n, route) => (n, { route with tags := c.staged.tags })
  | some "ignore-off" =>
    (deliver (some c.rs) c.peer c.received c.staged).map ((prepends rq c.peer, ·))
  | _ => spec

/-! ## Output -/

def list (show_ : α → String) (l : List α) : String :=
  if l.isEmpty then "-" else ",".intercalate (l.map show_)

def standards := list fun c : Standard => s!"{c.admin}:{c.value}"

def larges := list fun c : Large => s!"{c.admin}:{c.function}:{c.target}"

def Case.line (c : Case) (sent : Option (Nat × Route)) : String :=
  let answer := match sent with
    | none => "x x x x"
    | some (n, r) => s!"{n} {list toString r.path} {standards r.tags.standard} {larges r.tags.large}"
  s!"{if c.on then 1 else 0} {c.rs} {c.peer} {standards c.received.standard} \
{larges c.received.large} {list toString c.staged.path} {standards c.staged.tags.standard} \
{larges c.staged.tags.large} {answer}"

def mutations := ["announce-wins", "truncated-client", "truncated-route-server",
  "standard-needs-2-byte-route-server", "largest-count", "staged-tags-decide", "tags-stay",
  "ignore-off"]

def main (args : List String) : IO UInt32 := do
  let some (seed, cases, mutation) := (match args with
    | [s, c] => return (← s.toNat?, ← c.toNat?, none)
    | [s, c, m] => do guard (m ∈ mutations); return (← s.toNat?, ← c.toNat?, some m)
    | _ => none : Option (Nat × Nat × Option String))
    | IO.eprintln s!"usage: vectors <seed> <random cases> [{" | ".intercalate mutations}]"; return 2
  for c in exhaustive do IO.println (c.line (mutate mutation c))
  let mut g := mkStdGen seed
  for _ in [0:cases] do
    let (c, next) := genCase.run g
    g := next
    IO.println (c.line (mutate mutation c))
  return 0
