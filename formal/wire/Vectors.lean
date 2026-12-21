import Contracts

/-!
Writes test vectors: one `<rule> <input hex> <expected>` line per case, with the
expected result computed by the models in `Contracts.lean`. The random cases use
a fixed seed. Nothing here is proved. The generator only chooses inputs and
frames them for the public `rustbgpd-wire` decoders.
-/

open Wire

abbrev Gen := StateM StdGen

def pick (lo hi : Nat) : Gen Nat := fun g => randNat g lo hi

def bytes (n : Nat) : Gen (List Octet) :=
  (List.range n).mapM fun _ => return BitVec.ofNat 8 (← pick 0 255)

def hex (bs : List Octet) : String :=
  if bs.isEmpty then "-" else String.join (bs.map fun b => b.toHex)

def opt (f : α → String) : Option α → String
  | none => "reject"
  | some a => f a

def join (sep : String) (xs : List String) : String :=
  if xs.isEmpty then "-" else sep.intercalate xs

/-! ### Prefixes -/

def nlriCase (w : Nat) (input : List Octet) : String :=
  let shown := decodeNlri w input |>.map fun ps =>
    let text := ps.map fun (len, addr) => s!"{len}:{addr.toHex}"
    let encoded := ps.flatMap fun (len, addr) => encodePrefix w len addr
    s!"{join "," text} {hex encoded}"
  s!"nlri{w} {hex input} {opt id shown}"

def nlriCases (w : Nat) : Gen (List String) := do
  let mut out := [nlriCase w []]
  -- Every length octet, with the exact field, one octet less and one more.
  for len in List.range 256 do
    let n := (len + 7) / 8
    let l := BitVec.ofNat 8 len
    out := nlriCase w (l :: List.replicate n 0xff) :: out
    for size in [n - 1, n, n, n, n, n + 1] do
      out := nlriCase w (l :: (← bytes size)) :: out
  for _ in List.range 9000 do
    let mut input := []
    for _ in List.range (← pick 1 6) do
      let len ← pick 0 w
      input := input ++ BitVec.ofNat 8 len :: (← bytes ((len + 7) / 8))
    -- Cut some sequences short.
    if (← pick 0 4) = 0 then input := input.take (← pick 0 input.length)
    out := nlriCase w input :: out
  return out

/-! ### FlowSpec -/

def showTerm (t : Term) : String :=
  let bit (b : Bool) : String := if b then "1" else "0"
  let compare := match t.compare with
    | .numeric lt gt eq => bit lt ++ bit gt ++ bit eq
    | .bitmask not all => bit not ++ bit all
  s!"{bit t.and}{compare}:{t.value.toNat}"

/-- One NLRI (RFC 8955 §4.1, one length octet) holding one component. Trailing
octets must not start another component: every caller passes a first trailing
octet that breaks the ascending type order. -/
def flowCase (a : Afi) (type : Nat) (input : List Octet) : String :=
  let shown := do
    let f ← format a type
    let (terms, rest) ← decodeTerms f true input
    guard rest.isEmpty
    let encoded := encodeTerms f true terms
    return s!"{join "," (terms.map showTerm)} {hex encoded}"
  let nlri := BitVec.ofNat 8 (input.length + 1) :: BitVec.ofNat 8 type :: input
  s!"flow{if a = .ipv4 then 4 else 6} {hex nlri} {opt id shown}"

/-- Encoder input that no decoder returns: operand bits outside the component's
mask. The terms travel as a generic numeric or bitmask list. -/
def flowEncodeCase (a : Afi) (type : Nat) (terms : List Term) : Option String := do
  let f ← format a type
  let carrier : Format := if f.numeric then ⟨true, [1, 2, 4, 8], BitVec.allOnes 64⟩
    else ⟨false, [1, 2], 0xffff⟩
  return s!"encode{if a = .ipv4 then 4 else 6} {hex (BitVec.ofNat 8 type :: encodeTerms carrier true terms)
    } {hex (encodeTerms f true terms)}"

def randomTerm (numeric : Bool) : Gen Term := do
  let flag : Gen Bool := return (← pick 0 1) = 1
  let compare ← if numeric then pure (.numeric (← flag) (← flag) (← flag))
    else pure (.bitmask (← flag) (← flag))
  let bits ← pick 0 (if numeric then 64 else 16)
  return ⟨← flag, compare, BitVec.ofNat 64 (← pick 0 (2 ^ bits - 1))⟩

def flowCases : Gen (List String) := do
  let mut out := []
  for a in [Afi.ipv4, .ipv6] do
    for type in [0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14] do
      -- Every operator octet, as the first and as a later operator.
      for op in List.range 256 do
        let o := BitVec.ofNat 8 op
        let width := 2 ^ (op / 16 % 4)
        let stop : List Octet := if op < 128 then [0x81, 0x05] else []
        out := flowCase a type (o :: (← bytes width) ++ stop) :: out
        out := flowCase a type (o :: List.replicate width 0xff ++ stop) :: out
        out := flowCase a type (0x01 :: (← bytes 1) ++ o :: (← bytes width) ++ stop) :: out
        out := flowCase a type (o :: (← bytes (width - 1))) :: out
        if op ≥ 128 then out := flowCase a type (o :: (← bytes width) ++ [0]) :: out
      -- Random lists of up to six pairs.
      for _ in List.range 200 do
        let mut input := []
        let count ← pick 1 6
        for i in List.range count do
          let op := (← pick 0 127) + if i + 1 = count then 128 else 0
          let op := if (← pick 0 3) = 0 then op else op - op / 16 % 4 * 16
          input := input ++ BitVec.ofNat 8 op :: (← bytes (2 ^ (op / 16 % 4)))
        out := flowCase a type input :: out
      if let some f := format a type then
        for _ in List.range 200 do
          let terms ← (List.range (← pick 1 6)).mapM fun _ => randomTerm f.numeric
          out := (flowEncodeCase a type terms).toList ++ out
  return out

/-! ### AS_PATH reconstruction -/

def natOctets (n v : Nat) : List Octet :=
  (List.range n).map fun i => BitVec.ofNat 8 (v / 256 ^ (n - 1 - i))

def pathAttribute (flags type : Nat) (value : List Octet) : List Octet :=
  BitVec.ofNat 8 (flags + 0x10) :: BitVec.ofNat 8 type :: (natOctets 2 value.length ++ value)

def segmentOctets (width code : Nat) (asns : List Nat) : List Octet :=
  BitVec.ofNat 8 code :: BitVec.ofNat 8 asns.length :: asns.flatMap (natOctets width)

def pathOctets (width : Nat) (p : List Segment) : List Octet :=
  p.flatMap fun
    | .set asns => segmentOctets width 1 asns
    | .sequence asns => segmentOctets width 2 asns

def as4Octets (p : List As4Segment) : List Octet :=
  p.flatMap fun
    | .path s => pathOctets 4 [s]
    | .confed asns => segmentOctets 4 3 asns

def showPath (p : List Segment) : String :=
  join "/" (p.map fun
    | .set asns => "{" ++ join "," (asns.map toString) ++ "}"
    | .sequence asns => join "," (asns.map toString))

def aggregatorOctets (width : Nat) (a : Aggregator) : List Octet :=
  natOctets width a.asn ++ natOctets 4 a.address

def reconcileCase (r : Received) : String :=
  let width := if r.old then 2 else 4
  let input := pathAttribute 0x40 2 (pathOctets width r.asPath) ++
    (r.aggregator.map fun a => pathAttribute 0xc0 7 (aggregatorOctets width a)).getD [] ++
    (r.as4Path.map fun p => pathAttribute 0xc0 17 (as4Octets p)).getD [] ++
    (r.as4Aggregator.map fun a => pathAttribute 0xc0 18 (aggregatorOctets 4 a)).getD []
  let (path, aggregator) := reconcile r
  let shown := (aggregator.map fun a => s!"{a.asn}:{a.address}").getD "-"
  s!"{if r.old then "old" else "new"} {hex input} {showPath path} {shown}"

def chance (percent : Nat) : Gen Bool := return (← pick 1 100) ≤ percent

def sometimes (percent : Nat) (g : Gen α) : Gen (Option α) := do
  if (← chance percent) then return some (← g) else return none

def reconcileCases : Gen (List String) := do
  let asns (lo hi max : Nat) : Gen (List Nat) := do
    (List.range (← pick lo hi)).mapM fun _ => do
      if (← chance 20) then return asTrans else pick 1 max
  let mut out := []
  for i in List.range 12000 do
    let old ← chance 85
    let max := if old then 65535 else 4294967295
    let asPath ← (List.range (← pick 0 4)).mapM fun _ => do
      -- An AS_SET comes only from an OLD speaker here.
      if old && i % 4 = 0 && (← chance 30) then return Segment.set (← asns 1 3 max)
      else return .sequence (← asns 1 4 max)
    let as4Path ← sometimes 80 do
      (List.range (← pick 1 3)).mapM fun _ => do
        if (← chance 20) then return As4Segment.confed (← asns 1 3 4294967295)
        else return .path (.sequence (← asns 1 4 4294967295))
    let aggregator ← sometimes 60 do
      let asn ← if (← chance 60) then pure asTrans else pick 1 max
      return Aggregator.mk asn (← pick 0 4294967295)
    let as4Aggregator ← sometimes 60 do
      return Aggregator.mk (← pick 1 4294967295) (← pick 0 4294967295)
    out := reconcileCase ⟨old, asPath, as4Path, aggregator, as4Aggregator⟩ :: out
  return out

def main : IO Unit := do
  let gen : Gen (List String) := do
    return (← nlriCases 32) ++ (← nlriCases 128) ++ (← flowCases) ++ (← reconcileCases)
  let stdout ← IO.getStdout
  for line in (gen.run (mkStdGen 8955)).1 do stdout.putStrLn line
