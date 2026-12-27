/-!
RFC contracts for scalar wire rules, executable models, and proofs that the
models meet the contracts. Each section states the contract first, using the
RFC's own bit numbering and grammar. The models use the shifts, masks and
loops of a decoder. `Vectors.lean` runs the models to test `rustbgpd-wire`.
-/

namespace Wire

abbrev Octet := BitVec 8

/-- Bit `i` of a field in RFC order: bit 0 is the first (most significant)
bit of the first octet. -/
def wireBit (field : List Octet) (i : Nat) : Bool :=
  (field.getD (i / 8) 0).getMsbD (i % 8)

/-- Model: read octets as a big-endian number. -/
def bigEndian (bs : List Octet) : Nat := bs.foldl (fun n b => 256 * n + b.toNat) 0

theorem bigEndian_append (bs : List Octet) (b : Octet) :
    bigEndian (bs ++ [b]) = 2 ^ 8 * bigEndian bs + b.toNat := by
  simp [bigEndian]

theorem list_reverse_induction {P : List Octet → Prop} (nil : P [])
    (snoc : ∀ bs b, P bs → P (bs ++ [b])) (bs : List Octet) : P bs := by
  rw [← List.reverse_reverse bs]
  induction bs.reverse with
  | nil => exact nil
  | cons b t ih => rw [List.reverse_cons]; exact snoc _ _ ih

theorem bigEndian_testBit (bs : List Octet) (j : Nat) :
    (bigEndian bs).testBit j =
      (decide (j < 8 * bs.length) && wireBit bs (8 * bs.length - 1 - j)) := by
  induction bs using list_reverse_induction generalizing j with
  | nil => simp [bigEndian]
  | snoc bs b ih =>
    rw [bigEndian_append, Nat.testBit_two_pow_mul_add _ b.isLt]
    simp only [List.length_append, List.length_cons, List.length_nil]
    by_cases h : j < 8
    · have e1 : (8 * (bs.length + (0 + 1)) - 1 - j) / 8 = bs.length := by omega
      have e2 : (8 * (bs.length + (0 + 1)) - 1 - j) % 8 = 7 - j := by omega
      have e3 : j < 8 * (bs.length + (0 + 1)) := by omega
      have e4 : 7 - j < 8 := by omega
      have e5 : 8 - 1 - (7 - j) = j := by omega
      simp [wireBit, e1, e2, e3, h, BitVec.getMsbD, e4, e5, BitVec.getLsbD]
    · by_cases hb : j < 8 * (bs.length + (0 + 1))
      · have e1 : 8 * bs.length - 1 - (j - 8) = 8 * (bs.length + (0 + 1)) - 1 - j := by omega
        have e2 : j - 8 < 8 * bs.length := by omega
        have e3 : (8 * (bs.length + (0 + 1)) - 1 - j) / 8 < bs.length := by omega
        simp only [h, ite_false, ih, e1, e2, hb, decide_true, Bool.true_and, wireBit,
          List.getD_eq_getElem?_getD, List.getElem?_append_left e3]
      · have e2 : ¬ j - 8 < 8 * bs.length := by omega
        simp [h, ih, e2, hb]

/-! ## Prefix length and trailing bits

RFC 4271 §4.3 (IPv4) and RFC 4760 §5 (any family) encode a prefix as
`<length, prefix>`. -/

/-- One `<length, prefix>` pair for addresses of `w` bits. -/
structure IsPrefix (w : Nat) (wire : List Octet) (len : Nat) (addr : BitVec w) : Prop where
  /-- RFC 7606 §5.3: a length above the address size is a syntax error. -/
  fits : len ≤ w
  /-- "The Length field indicates the length in bits of the IP address prefix",
  and the prefix is followed by "enough trailing bits to make the end of the
  field fall on an octet boundary" (RFC 4271 §4.3). -/
  shape : ∃ l field, wire = l :: field ∧ l.toNat = len ∧
    len ≤ 8 * field.length ∧ 8 * field.length < len + 8 ∧
    /- The first `len` bits are the address. "Note that the value of trailing
    bits is irrelevant" (RFC 4760 §5), so no clause reads them. The decoded
    address has zeros there. -/
    ∀ i, i < w → addr.getMsbD i = (decide (i < len) && wireBit field i)

/-- A sequence of prefixes fills the whole NLRI field. -/
inductive IsNlri (w : Nat) : List (Nat × BitVec w) → List Octet → Prop
  | nil : IsNlri w [] []
  | cons : IsPrefix w wire len addr → IsNlri w ps rest →
      IsNlri w ((len, addr) :: ps) (wire ++ rest)

/-- Model: ones above the host bits, computed as `!((1 << (w - len)) - 1)`. -/
def netmask (w len : Nat) : BitVec w := ~~~((1#w <<< (w - len)) - 1#w)

def decodePrefix (w : Nat) : List Octet → Option (Nat × BitVec w × List Octet)
  | [] => none
  | l :: rest =>
    let n := (l.toNat + 7) / 8
    if l.toNat > w ∨ rest.length < n then none
    else
      let padded := rest.take n ++ List.replicate (w / 8 - n) 0
      some (l.toNat, BitVec.ofNat w (bigEndian padded) &&& netmask w l.toNat, rest.drop n)

theorem decodePrefix_shorter (h : decodePrefix w bytes = some (len, addr, rest)) :
    rest.length < bytes.length := by
  cases bytes with
  | nil => simp [decodePrefix] at h
  | cons l t =>
    simp only [decodePrefix] at h
    split at h <;> simp_all
    rw [← h.2.2]; simp; omega

def decodeNlri (w : Nat) (bytes : List Octet) : Option (List (Nat × BitVec w)) :=
  if bytes = [] then some []
  else match h : decodePrefix w bytes with
    | none => none
    | some (len, addr, rest) =>
      have := decodePrefix_shorter h
      (decodeNlri w rest).map ((len, addr) :: ·)
termination_by bytes.length

def encodePrefix (w len : Nat) (addr : BitVec w) : List Octet :=
  BitVec.ofNat 8 len ::
    (List.range ((len + 7) / 8)).map fun i => (addr >>> (w - 8 * (i + 1))).setWidth 8

theorem netmask_getMsbD (hlen : len ≤ w) (hi : i < w) :
    (netmask w len).getMsbD i = decide (i < len) := by
  have hw : w - 1 - i < w := by omega
  simp only [netmask, BitVec.getMsbD, hi, decide_true, Bool.true_and, BitVec.getLsbD_not, hw]
  by_cases h0 : len = 0
  · subst h0
    have : (1#w <<< (w - 0) - 1#w) = BitVec.allOnes w := by
      apply BitVec.eq_of_toNat_eq
      have : 1 < 2 ^ w := Nat.one_lt_two_pow (by omega)
      simp [Nat.mod_eq_of_lt this]
    rw [this]; simp [hw]
  · have : (1#w <<< (w - len) - 1#w).toNat = 2 ^ (w - len) - 1 := by
      have hp : 2 ^ (w - len) < 2 ^ w := Nat.pow_lt_pow_right (by omega) (by omega)
      have h1 : 1 < 2 ^ w := Nat.one_lt_two_pow (by omega)
      have h2 : 0 < 2 ^ (w - len) := Nat.two_pow_pos _
      rw [BitVec.toNat_sub, BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
      simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt h1, Nat.one_mul, Nat.mod_eq_of_lt hp]
      rw [show 2 ^ w - 1 + 2 ^ (w - len) = (2 ^ (w - len) - 1) + 2 ^ w by omega,
        Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    rw [BitVec.getLsbD, this, Nat.testBit_two_pow_sub_one]
    have : w - 1 - i < w - len ↔ ¬ i < len := by omega
    simp only [this, decide_not, Bool.not_not]

theorem decodePrefix_addr (hw : w % 8 = 0) (hlen : len ≤ w) (field : List Octet)
    (hf : field.length = (len + 7) / 8) (hi : i < w) :
    (BitVec.ofNat w (bigEndian (field ++ List.replicate (w / 8 - (len + 7) / 8) 0)) &&&
      netmask w len).getMsbD i = (decide (i < len) && wireBit field i) := by
  rw [BitVec.getMsbD_and, netmask_getMsbD hlen hi]
  by_cases h : i < len
  · have total : 8 * (field ++ List.replicate (w / 8 - (len + 7) / 8) (0 : Octet)).length = w := by
      simp; omega
    have e : w - 1 - (w - 1 - i) = i := by omega
    have lt : w - 1 - i < w := by omega
    have inside : i / 8 < field.length := by omega
    simp only [BitVec.getMsbD, hi, decide_true, Bool.true_and, BitVec.getLsbD_ofNat, lt,
      bigEndian_testBit, total, e, h, Bool.and_true]
    simp [wireBit, List.getElem?_append_left inside]
  · simp [h]

/-- The decoder accepts exactly the RFC encodings and returns their prefix. -/
theorem decodePrefix_iff (hw : w % 8 = 0) :
    decodePrefix w bytes = some (len, addr, rest) ↔
      ∃ wire, bytes = wire ++ rest ∧ IsPrefix w wire len addr := by
  constructor
  · intro h
    cases bytes with
    | nil => simp [decodePrefix] at h
    | cons l t =>
      simp only [decodePrefix] at h
      split at h
      · simp at h
      · rename_i ok
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl, rfl⟩ := h
        have hn : (t.take ((l.toNat + 7) / 8)).length = (l.toNat + 7) / 8 := by simp; omega
        refine ⟨l :: t.take ((l.toNat + 7) / 8), by simp, by omega, l, _, rfl, rfl, ?_, ?_, ?_⟩
        · omega
        · omega
        · intro i hi
          exact decodePrefix_addr hw (by omega) _ hn hi
  · rintro ⟨wire, rfl, fits, l, field, rfl, rfl, lo, hi, bits⟩
    have hn : field.length = (l.toNat + 7) / 8 := by omega
    have ok : ¬ (l.toNat > w ∨ (field ++ rest).length < (l.toNat + 7) / 8) := by simp; omega
    simp only [List.cons_append, decodePrefix]
    rw [ite_eq_right ok, ← hn, List.take_left', List.drop_left'] <;> try rfl
    simp only [Option.some.injEq, Prod.mk.injEq, true_and, and_true]
    apply BitVec.eq_of_getMsbD_eq
    intro i hlt
    rw [bits i hlt, hn]
    exact decodePrefix_addr hw fits field hn hlt

theorem decodeNlri_iff (hw : w % 8 = 0) :
    decodeNlri w bytes = some ps ↔ IsNlri w ps bytes := by
  constructor
  · intro h
    induction bytes using decodeNlri.induct w generalizing ps with
    | case1 => simp [decodeNlri] at h; subst h; exact .nil
    | case2 bytes ne bad => rw [decodeNlri] at h; simp [ne] at h; split at h <;> simp_all
    | case3 bytes ne len addr rest ok _ ih =>
      rw [decodeNlri] at h; simp only [ne, ite_false] at h
      split at h
      · simp at h
      · rename_i ok'
        rw [ok] at ok'; cases ok'
        simp only [Option.map_eq_some_iff] at h
        obtain ⟨ps', h, rfl⟩ := h
        obtain ⟨wire, rfl, isP⟩ := (decodePrefix_iff hw).1 ok
        exact .cons isP (ih h)
  · intro h
    induction h with
    | nil => simp [decodeNlri]
    | @cons wire len addr ps rest isP tail ih =>
      have ok := (decodePrefix_iff (bytes := wire ++ rest) (rest := rest) hw).2 ⟨wire, rfl, isP⟩
      have ne : wire ++ rest ≠ [] := by
        obtain ⟨_, _, _, rfl, _⟩ := isP; simp
      rw [decodeNlri]; simp only [ne, ite_false]
      split
      · rename_i bad; rw [ok] at bad; cases bad
      · rename_i ok'; rw [ok] at ok'; cases ok'; simp [ih]

/-- Encoding a canonical prefix (no bits set past its length) is a valid RFC
encoding of that prefix. -/
theorem encodePrefix_valid (hw : w % 8 = 0) (small : w < 256) (fits : len ≤ w) (addr : BitVec w)
    (canonical : ∀ i, len ≤ i → i < w → addr.getMsbD i = false) :
    IsPrefix w (encodePrefix w len addr) len addr := by
  refine ⟨fits, _, _, rfl, by simp; omega, by simp; omega, by simp; omega, ?_⟩
  intro i hi
  by_cases h : i < len
  · have e1 : i / 8 < (len + 7) / 8 := by omega
    have e2 : i % 8 < 8 := by omega
    have e3 : w - 8 * (i / 8 + 1) + (8 - 1 - i % 8) = w - 1 - i := by omega
    simp only [wireBit, h, decide_true, Bool.true_and, List.getD_eq_getElem?_getD]
    simp [e1, BitVec.getMsbD, hi, e2, e3]
    omega
  · simp [h, canonical i (by omega) hi]

/-! ## FlowSpec operators

RFC 8955 §4.2.1 and §4.2.2, RFC 8956 §3.6 and §3.7. A component after its type
octet is a list of `{op, value}` pairs. -/

/-- The comparison bits of an operator octet. -/
inductive Compare where
  | numeric (lt gt eq : Bool)
  | bitmask (not all : Bool)
deriving DecidableEq, Inhabited

/-- One decoded pair. The end-of-list bit is implied by its position. -/
structure Term where
  and : Bool
  compare : Compare
  value : BitVec 64
deriving DecidableEq, Inhabited

inductive Afi where
  | ipv4
  | ipv6
deriving DecidableEq

/-- What §4.2.2 fixes for each component type. -/
structure Component where
  /-- Numeric (§4.2.1.1) or bitmask (§4.2.1.2) operator. -/
  numeric : Bool
  /-- Operand lengths in octets that the RFC allows. -/
  widths : List Nat
  /-- Operand bits with a meaning, counted from the least significant bit. -/
  defined : Nat → Prop

/-- The component types that carry operators. Lengths given with SHOULD are not
limits. Only the MUST clauses restrict `widths`. -/
inductive IsComponent : Afi → Nat → Component → Prop
  /-- Types 3-8 and 10 (§4.2.2.3-§4.2.2.8, §4.2.2.10): any numeric length. -/
  | numeric (a) : t ∈ [3, 4, 5, 6, 7, 8, 10] → IsComponent a t ⟨true, [1, 2, 4, 8], fun _ => True⟩
  /-- §4.2.2.9: "Type 9 component bitmasks MUST be encoded as 1- or 2-octet
  bitmask". -/
  | tcpFlags (a) : IsComponent a 9 ⟨false, [1, 2], fun _ => True⟩
  /-- §4.2.2.11: "Type 11 component values MUST be encoded as single octet",
  "The six least significant bits contain the DSCP value." -/
  | dscp (a) : IsComponent a 11 ⟨true, [1], fun j => j < 6⟩
  /-- §4.2.2.12: "The Type 12 component bitmask MUST be encoded as single octet
  bitmask". Figure 4 defines LF, FF, IsF and DF. -/
  | fragment4 : IsComponent .ipv4 12 ⟨false, [1], fun j => j ∈ [3, 2, 1, 0]⟩
  /-- RFC 8956 §3.6 keeps the single octet and defines only LF, FF and IsF. -/
  | fragment6 : IsComponent .ipv6 12 ⟨false, [1], fun j => j ∈ [3, 2, 1]⟩
  /-- RFC 8956 §3.7: IPv6 only, any numeric length (4 octets is a SHOULD). -/
  | flowLabel : IsComponent .ipv6 13 ⟨true, [1, 2, 4, 8], fun _ => True⟩

/-- Figures 2 and 3: comparison bits by their RFC bit number. -/
def CompareBits (c : Component) (op : Octet) : Compare → Prop
  | .numeric lt gt eq =>
      c.numeric = true ∧ op.getMsbD 5 = lt ∧ op.getMsbD 6 = gt ∧ op.getMsbD 7 = eq
  | .bitmask not all => c.numeric = false ∧ op.getMsbD 6 = not ∧ op.getMsbD 7 = all

/-- What a receiver must read from one pair. -/
structure IsPair (c : Component) (first last : Bool) (t : Term) (op : Octet)
    (operand : List Octet) : Prop where
  /-- "e (end-of-list bit): Set in the last {op, value} pair in the list". -/
  endOfList : op.getMsbD 0 = last
  /-- The AND bit "MUST be treated as always unset on decoding" in the first
  operator octet. -/
  and : t.and = (!first && op.getMsbD 1)
  /-- "The length of the value field for this operator given as (1 << len)". -/
  length : operand.length = 2 ^ (2 * (op.getMsbD 2).toNat + (op.getMsbD 3).toNat)
  allowed : operand.length ∈ c.widths
  compare : CompareBits c op t.compare
  /-- Bit `j` of the value, from the least significant end. Undefined bits are
  ignored. -/
  value : ∀ j, j < 64 → (t.value.getLsbD j = true ↔
    j < 8 * operand.length ∧ c.defined j ∧ wireBit operand (8 * operand.length - 1 - j) = true)

/-- `[op, value]+`: every pair but the last has the end-of-list bit clear. -/
inductive IsPairs (c : Component) : Bool → List Term → List Octet → Prop
  | last : IsPair c first true t op operand → IsPairs c first [t] (op :: operand)
  | more : IsPair c first false t op operand → IsPairs c false ts wire →
      IsPairs c first (t :: ts) (op :: (operand ++ wire))

/-- What a sender must also do for one pair: bits drawn as 0 "MUST be set to 0
on NLRI encoding", the first AND bit "MUST be encoded as unset", and operand
bits without a meaning are 0. -/
structure IsCleanPair (c : Component) (first : Bool) (op : Octet) (operand : List Octet) :
    Prop where
  /-- As in `IsPair`, so `IsClean` and `IsPairs` split the octets alike. -/
  length : operand.length = 2 ^ (2 * (op.getMsbD 2).toNat + (op.getMsbD 3).toNat)
  numeric : c.numeric = true → op.getMsbD 4 = false
  bitmask : c.numeric = false → op.getMsbD 4 = false ∧ op.getMsbD 5 = false
  first : first = true → op.getMsbD 1 = false
  operand : ∀ j, j < 8 * operand.length → ¬ c.defined j →
    wireBit operand (8 * operand.length - 1 - j) = false

inductive IsClean (c : Component) : Bool → List Octet → Prop
  | nil : IsClean c first []
  | cons : IsCleanPair c first op operand → IsClean c false wire →
      IsClean c first (op :: (operand ++ wire))

/-- One DSCP pair with reserved operand bits set is a valid list, but not clean. -/
theorem reserved_dscp_bits_unclean (hc : IsComponent a 11 c) :
    IsPairs c true [⟨false, .numeric false false true, 0⟩] [0x81, 0xc0] ∧
      ¬ IsClean c true [0x81, 0xc0] := by
  cases hc with
  | numeric _ h => simp at h
  | dscp =>
  constructor
  · exact .last ⟨rfl, rfl, rfl, by simp, ⟨rfl, rfl, rfl, rfl⟩, by decide +kernel⟩
  · generalize h : ([0x81, 0xc0] : List Octet) = wire
    intro clean
    cases clean with
    | nil => cases h
    | @cons _ op operand tail pair _ =>
      obtain ⟨rfl, h⟩ := List.cons.inj h
      have len : operand.length = 1 := pair.length
      match operand, len, h, pair with
      | [o], _, h, pair =>
        cases h
        exact absurd (pair.operand 7 (by simp) (by simp)) (by decide)

/-- Model parameters: allowed widths and an operand mask. -/
structure Format where
  numeric : Bool
  widths : List Nat
  mask : BitVec 64

def format (a : Afi) (type : Nat) : Option Format :=
  match type with
  | 3 | 4 | 5 | 6 | 7 | 8 | 10 => some ⟨true, [1, 2, 4, 8], BitVec.allOnes 64⟩
  | 9 => some ⟨false, [1, 2], 0xffff⟩
  | 11 => some ⟨true, [1], 0x3f⟩
  | 12 => some ⟨false, [1], if a = .ipv6 then 0x0e else 0x0f⟩
  | 13 => if a = .ipv6 then some ⟨true, [1, 2, 4, 8], BitVec.allOnes 64⟩ else none
  | _ => none

def decodeCompare (numeric : Bool) (op : Octet) : Compare :=
  if numeric then .numeric (op &&& 4 != 0) (op &&& 2 != 0) (op &&& 1 != 0)
  else .bitmask (op &&& 2 != 0) (op &&& 1 != 0)

def decodeTerms (f : Format) (first : Bool) : List Octet → Option (List Term × List Octet)
  | [] => none
  | op :: rest =>
    let width := 2 ^ ((op >>> 4) &&& 3).toNat
    if width ∉ f.widths ∨ rest.length < width then none
    else
      let t : Term := ⟨!first && op &&& 0x40 != 0, decodeCompare f.numeric op,
        BitVec.ofNat 64 (bigEndian (rest.take width)) &&& f.mask⟩
      if op &&& 0x80 != 0 then some ([t], rest.drop width)
      else (decodeTerms f false (rest.drop width)).map fun (ts, tail) => (t :: ts, tail)
termination_by bytes => bytes.length
decreasing_by simp only [List.length_drop, List.length_cons]; exact Nat.lt_succ_of_le (Nat.sub_le _ _)

def lengthCode (v : BitVec 64) : Nat :=
  if v.toNat ≤ 0xff then 0 else if v.toNat ≤ 0xffff then 1
  else if v.toNat ≤ 0xffffffff then 2 else 3

def encodeCompare : Compare → Octet
  | .numeric lt gt eq => (if lt then 4 else 0) ||| (if gt then 2 else 0) ||| (if eq then 1 else 0)
  | .bitmask not all => (if not then 2 else 0) ||| (if all then 1 else 0)

def bigEndianOctets (n : Nat) (v : BitVec 64) : List Octet :=
  (List.range n).map fun i => (v >>> (8 * (n - 1 - i))).setWidth 8

def encodeOp (last and : Bool) (code : Nat) (compare : Compare) : Octet :=
  (if last then 0x80 else 0) ||| (if and then 0x40 else 0) ||| (BitVec.ofNat 8 code <<< 4) |||
    encodeCompare compare

def encodeTerms (f : Format) (first : Bool) : List Term → List Octet
  | [] => []
  | t :: ts =>
    let v := t.value &&& f.mask
    encodeOp ts.isEmpty (!first && t.and) (lengthCode v) t.compare ::
      (bigEndianOctets (2 ^ lengthCode v) v ++ encodeTerms f false ts)

/-- What the encoder puts on the wire for in-memory pairs: the first AND bit
and undefined operand bits are dropped. -/
def normalize (f : Format) (first : Bool) : List Term → List Term
  | [] => []
  | t :: ts => ⟨!first && t.and, t.compare, t.value &&& f.mask⟩ :: normalize f false ts

/-- The model's masks and widths agree with the component contract. -/
structure Agrees (f : Format) (c : Component) : Prop where
  numeric : f.numeric = c.numeric
  widths : f.widths = c.widths
  mask : ∀ n ∈ c.widths, ∀ j, j < 8 * n → (f.mask.getLsbD j = true ↔ c.defined j)
  /-- Masked values fit an allowed width. -/
  fits : ∀ v : BitVec 64, 2 ^ lengthCode (v &&& f.mask) ∈ c.widths

theorem format_iff : (∃ f, format a t = some f) ↔ ∃ c, IsComponent a t c := by
  constructor
  · rintro ⟨f, h⟩
    unfold format at h
    split at h
    all_goals first
      | exact ⟨_, .numeric a (by decide)⟩
      | exact ⟨_, .tcpFlags a⟩
      | exact ⟨_, .dscp a⟩
      | (cases a; exact ⟨_, .fragment4⟩; exact ⟨_, .fragment6⟩)
      | (cases a <;> simp at h; exact ⟨_, .flowLabel⟩)
      | simp at h
  · rintro ⟨c, h⟩
    cases h with
    | numeric _ h => simp at h; rcases h with h|h|h|h|h|h|h <;> subst h <;> exact ⟨_, rfl⟩
    | tcpFlags => exact ⟨_, rfl⟩
    | dscp => exact ⟨_, rfl⟩
    | fragment4 => exact ⟨_, rfl⟩
    | fragment6 => exact ⟨_, rfl⟩
    | flowLabel => exact ⟨_, rfl⟩

theorem lengthCode_cases (v : BitVec 64) :
    (lengthCode v = 0 ∧ v.toNat < 2 ^ 8) ∨ (lengthCode v = 1 ∧ v.toNat < 2 ^ 16) ∨
    (lengthCode v = 2 ∧ v.toNat < 2 ^ 32) ∨ (lengthCode v = 3 ∧ v.toNat < 2 ^ 64) := by
  have := v.isLt
  unfold lengthCode
  repeat' split
  all_goals simp; omega

theorem lengthCode_lt (v : BitVec 64) : v.toNat < 2 ^ (8 * 2 ^ lengthCode v) := by
  rcases lengthCode_cases v with h|h|h|h <;> rw [h.1] <;> exact h.2

theorem and_toNat_le (v m : BitVec 64) : (v &&& m).toNat ≤ m.toNat := by
  rw [BitVec.toNat_and]; exact Nat.and_le_right

theorem format_agrees (h : format a t = some f) (hc : IsComponent a t c) : Agrees f c := by
  have wide : ∀ v : BitVec 64, 2 ^ lengthCode v ∈ [1, 2, 4, 8] := by
    intro v; rcases lengthCode_cases v with h|h|h|h <;> simp [h.1]
  have all : ∀ n ∈ [1, 2, 4, 8], ∀ j, j < 8 * n →
      ((BitVec.allOnes 64).getLsbD j = true ↔ True) := by
    intro n hn j hj
    have : j < 64 := by simp at hn; rcases hn with h|h|h|h <;> subst h <;> omega
    simp only [BitVec.getLsbD_allOnes, this, decide_true]
  have byte : ∀ m : BitVec 64, m.toNat ≤ 0xff → ∀ v, 2 ^ lengthCode (v &&& m) ∈ [1] := by
    intro m hm v
    have := and_toNat_le v m
    rw [lengthCode, ite_eq_left (by omega)]; simp
  cases hc with
  | numeric _ ht =>
    simp at ht
    rcases ht with ht|ht|ht|ht|ht|ht|ht <;> subst ht <;> cases h <;>
      exact ⟨rfl, rfl, all, fun v => wide _⟩
  | flowLabel => cases h; exact ⟨rfl, rfl, all, fun v => wide _⟩
  | tcpFlags =>
    cases h
    refine ⟨rfl, rfl, by decide +kernel, fun v => ?_⟩
    have := and_toNat_le v 0xffff
    have e : (0xffff : BitVec 64).toNat = 0xffff := rfl
    simp only [lengthCode]
    split
    · simp
    · rw [ite_eq_left (by omega)]; simp
  | dscp => cases h; exact ⟨rfl, rfl, by decide +kernel, byte _ (by decide)⟩
  | fragment4 => cases h; exact ⟨rfl, rfl, by decide +kernel, byte _ (by decide)⟩
  | fragment6 => cases h; exact ⟨rfl, rfl, by decide +kernel, byte _ (by decide)⟩

theorem op_bits : ∀ op : Octet, (op &&& 0x80 != 0) = op.getMsbD 0 ∧
    (op &&& 0x40 != 0) = op.getMsbD 1 ∧
    ((op >>> 4) &&& 3).toNat = 2 * (op.getMsbD 2).toNat + (op.getMsbD 3).toNat ∧
    (op &&& 4 != 0) = op.getMsbD 5 ∧ (op &&& 2 != 0) = op.getMsbD 6 ∧
    (op &&& 1 != 0) = op.getMsbD 7 := by
  decide +kernel

theorem compareBits_iff (c : Component) (op : Octet) (x : Compare) :
    CompareBits c op x ↔ x = decodeCompare c.numeric op := by
  obtain ⟨_, _, _, h5, h6, h7⟩ := op_bits op
  cases hn : c.numeric <;> cases x <;>
    simp only [CompareBits, decodeCompare, hn, h5, h6, h7] <;> simp [eq_comm]

/-- The term the model reads from an operator and its operand. -/
def modelTerm (f : Format) (first : Bool) (op : Octet) (operand : List Octet) : Term :=
  ⟨!first && op &&& 0x40 != 0, decodeCompare f.numeric op,
    BitVec.ofNat 64 (bigEndian operand) &&& f.mask⟩

theorem isPair_iff (ag : Agrees f c) : IsPair c first last t op operand ↔
    last = (op &&& 0x80 != 0) ∧ operand.length = 2 ^ ((op >>> 4) &&& 3).toNat ∧
    operand.length ∈ f.widths ∧ t = modelTerm f first op operand := by
  obtain ⟨h0, h1, hl, _⟩ := op_bits op
  have value : operand.length ∈ c.widths → ∀ j, j < 64 →
      ((BitVec.ofNat 64 (bigEndian operand) &&& f.mask).getLsbD j = true ↔
        j < 8 * operand.length ∧ c.defined j ∧
          wireBit operand (8 * operand.length - 1 - j) = true) := by
    intro hw j hj
    simp only [BitVec.getLsbD_and, BitVec.getLsbD_ofNat, bigEndian_testBit, hj, decide_true,
      Bool.true_and, Bool.and_eq_true, decide_eq_true_eq]
    constructor
    · rintro ⟨⟨lt, b⟩, m⟩; exact ⟨lt, (ag.mask _ hw j lt).1 m, b⟩
    · rintro ⟨lt, d, b⟩; exact ⟨⟨lt, b⟩, (ag.mask _ hw j lt).2 d⟩
  rw [h0, hl, ag.widths]
  constructor
  · intro p
    refine ⟨p.endOfList.symm, p.length, p.allowed, ?_⟩
    obtain ⟨and, compare, v⟩ := t
    simp only [modelTerm, Term.mk.injEq, h1, ag.numeric]
    refine ⟨p.and, (compareBits_iff c op _).1 p.compare, ?_⟩
    apply BitVec.eq_of_getLsbD_eq
    intro j hj
    exact Bool.eq_iff_iff.2 ((p.value j hj).trans (value p.allowed j hj).symm)
  · rintro ⟨rfl, len, allowed, rfl⟩
    exact ⟨rfl, by rw [modelTerm, h1], len, allowed,
      (compareBits_iff c op _).2 (by simp [modelTerm, ag.numeric]), value allowed⟩

/-- The decoder accepts exactly the RFC pair lists and returns their terms. -/
theorem decodeTerms_iff (ag : Agrees f c) :
    decodeTerms f first bytes = some (ts, rest) ↔
      ∃ wire, bytes = wire ++ rest ∧ IsPairs c first ts wire := by
  constructor
  · intro h
    induction first, bytes using decodeTerms.induct f generalizing ts with
    | case1 first => simp [decodeTerms] at h
    | case2 first op t width bad => rw [decodeTerms, ite_eq_left bad] at h; cases h
    | case3 first op t width ok stop =>
      rw [decodeTerms, ite_eq_right ok, ite_eq_left stop] at h
      cases h
      have ⟨mem, len⟩ : width ∈ f.widths ∧ width ≤ t.length := by
        simp only [not_or, Decidable.not_not, Nat.not_lt] at ok; exact ok
      have hl : (t.take width).length = width := by simp; omega
      exact ⟨op :: t.take width, by simp [width],
        .last ((isPair_iff ag).2 ⟨stop.symm, hl, hl.symm ▸ mem, rfl⟩)⟩
    | case4 first op t width ok go ih =>
      rw [decodeTerms, ite_eq_right ok, ite_eq_right go] at h
      simp only [Option.map_eq_some_iff] at h
      obtain ⟨⟨ts', tail⟩, h, e⟩ := h
      cases e
      have ⟨mem, len⟩ : width ∈ f.widths ∧ width ≤ t.length := by
        simp only [not_or, Decidable.not_not, Nat.not_lt] at ok; exact ok
      have hl : (t.take width).length = width := by simp; omega
      obtain ⟨wire, e, ps⟩ := ih h
      refine ⟨op :: (t.take width ++ wire), ?_,
        .more ((isPair_iff ag).2 ⟨by simpa using go, hl, hl.symm ▸ mem, rfl⟩) ps⟩
      simp [List.append_assoc, ← e]
  · rintro ⟨wire, rfl, h⟩
    induction h with
    | last p =>
      obtain ⟨stop, len, mem, rfl⟩ := (isPair_iff ag).1 p
      rw [List.cons_append, decodeTerms, ← len, ← stop]
      simp [mem, modelTerm]
    | more p _ ih =>
      obtain ⟨go, len, mem, rfl⟩ := (isPair_iff ag).1 p
      rw [List.cons_append, decodeTerms, ← len, ← go]
      simp [mem, modelTerm, ih]

/-- The operator list of every component type, stated against the RFC types. -/
theorem decodeComponent_iff (h : format a t = some f) (hc : IsComponent a t c) :
    decodeTerms f true bytes = some (ts, rest) ↔
      ∃ wire, bytes = wire ++ rest ∧ IsPairs c true ts wire :=
  decodeTerms_iff (format_agrees h hc)

theorem bigEndianOctets_bit (hj : j < 8 * n) :
    wireBit (bigEndianOctets n v) (8 * n - 1 - j) = v.getLsbD j := by
  have e1 : (8 * n - 1 - j) / 8 < n := by omega
  have e2 : (8 * n - 1 - j) % 8 < 8 := by omega
  have e3 : 8 - 1 - (8 * n - 1 - j) % 8 < 8 := by omega
  have e4 : 8 * (n - 1 - (8 * n - 1 - j) / 8) + (8 - 1 - (8 * n - 1 - j) % 8) = j := by omega
  simp [wireBit, bigEndianOctets, e1, BitVec.getMsbD, e2, e3, e4]

theorem encodeOp_numeric : ∀ last and lt gt eq : Bool, ∀ code < 4,
    let op := encodeOp last and code (.numeric lt gt eq)
    op.getMsbD 0 = last ∧ op.getMsbD 1 = and ∧ op.getMsbD 4 = false ∧
    2 * (op.getMsbD 2).toNat + (op.getMsbD 3).toNat = code ∧
    op.getMsbD 5 = lt ∧ op.getMsbD 6 = gt ∧ op.getMsbD 7 = eq := by
  decide +kernel

theorem encodeOp_bitmask : ∀ last and not all : Bool, ∀ code < 4,
    let op := encodeOp last and code (.bitmask not all)
    op.getMsbD 0 = last ∧ op.getMsbD 1 = and ∧ op.getMsbD 4 = false ∧ op.getMsbD 5 = false ∧
    2 * (op.getMsbD 2).toNat + (op.getMsbD 3).toNat = code ∧
    op.getMsbD 6 = not ∧ op.getMsbD 7 = all := by
  decide +kernel

def Compare.isNumeric : Compare → Bool
  | .numeric .. => true
  | .bitmask .. => false

theorem encodePair_valid {t : Term} (ag : Agrees f c) (kind : t.compare.isNumeric = c.numeric) (last : Bool) :
    let v := t.value &&& f.mask
    let op := encodeOp last (!first && t.and) (lengthCode v) t.compare
    let operand := bigEndianOctets (2 ^ lengthCode v) v
    IsPair c first last ⟨!first && t.and, t.compare, v⟩ op operand ∧
      IsCleanPair c first op operand := by
  intro v op operand
  have hc : lengthCode v < 4 := by rcases lengthCode_cases v with h|h|h|h <;> omega
  have hl : operand.length = 2 ^ lengthCode v := by simp [operand, bigEndianOctets]
  have allowed : operand.length ∈ c.widths := hl ▸ ag.fits t.value
  have bits : ∀ j, j < 8 * operand.length →
      wireBit operand (8 * operand.length - 1 - j) = v.getLsbD j := by
    intro j hj; rw [hl] at hj ⊢; exact bigEndianOctets_bit hj
  have masked : ∀ j, j < 8 * operand.length → v.getLsbD j = true → c.defined j := by
    intro j hj h
    exact (ag.mask _ allowed j hj).1 (by simp [v] at h; simp [h.2])
  have value : ∀ j, j < 64 → (v.getLsbD j = true ↔ j < 8 * operand.length ∧ c.defined j ∧
      wireBit operand (8 * operand.length - 1 - j) = true) := by
    intro j _
    constructor
    · intro h
      have lt : j < 8 * operand.length := by
        rw [hl]; false_or_by_contra
        have := Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (lengthCode_lt v)
          (Nat.pow_le_pow_right (by omega) (Nat.le_of_not_lt ‹_›)))
        rw [BitVec.getLsbD, this] at h; cases h
      exact ⟨lt, masked j lt h, bits j lt ▸ h⟩
    · rintro ⟨lt, _, h⟩; exact bits j lt ▸ h
  have clean : ∀ j, j < 8 * operand.length → ¬ c.defined j →
      wireBit operand (8 * operand.length - 1 - j) = false := by
    intro j hj nd
    rw [bits j hj]
    exact Bool.eq_false_iff.2 fun h => nd (masked j hj h)
  cases hk : t.compare with
  | numeric lt gt eq =>
    have o := encodeOp_numeric last (!first && t.and) lt gt eq _ hc
    simp only [← hk] at o
    obtain ⟨o0, o1, o4, ol, o5, o6, o7⟩ := o
    simp only [hk, Compare.isNumeric] at kind
    exact ⟨⟨o0, by simp [op, o1], by rw [hl, ol], allowed, ⟨kind.symm, o5, o6, o7⟩, value⟩,
      ⟨by rw [hl, ol], fun _ => o4, by simp [← kind], fun h => o1.trans (by simp [h]), clean⟩⟩
  | bitmask not all =>
    have o := encodeOp_bitmask last (!first && t.and) not all _ hc
    simp only [← hk] at o
    obtain ⟨o0, o1, o4, o5, ol, o6, o7⟩ := o
    simp only [hk, Compare.isNumeric] at kind
    exact ⟨⟨o0, by simp [op, o1], by rw [hl, ol], allowed, ⟨kind.symm, o6, o7⟩, value⟩,
      ⟨by rw [hl, ol], by simp [← kind], fun _ => ⟨o4, o5⟩, fun h => o1.trans (by simp [h]), clean⟩⟩

/-- Encoding any nonempty term list of the right kind yields a valid, clean RFC
pair list for the normalized terms. -/
theorem encodeTerms_valid {ts : List Term} (ag : Agrees f c) (ne : ts ≠ [])
    (kind : ∀ t ∈ ts, t.compare.isNumeric = c.numeric) :
    IsPairs c first (normalize f first ts) (encodeTerms f first ts) ∧
      IsClean c first (encodeTerms f first ts) := by
  induction ts generalizing first with
  | nil => exact absurd rfl ne
  | cons t ts ih =>
    have pair := encodePair_valid (first := first) ag (kind t (by simp)) ts.isEmpty
    cases ts with
    | nil => simpa [normalize, encodeTerms] using
        And.intro (IsPairs.last pair.1) (IsClean.cons pair.2 .nil)
    | cons u us =>
      have tail := ih (first := false) (by simp) fun t h => kind t (by simp [h])
      exact ⟨.more pair.1 tail.1, .cons pair.2 tail.2⟩

theorem encodeComponent_valid {ts : List Term} (h : format a t = some f)
    (hc : IsComponent a t c) (ne : ts ≠ [])
    (kind : ∀ t ∈ ts, t.compare.isNumeric = c.numeric) :
    IsPairs c true (normalize f true ts) (encodeTerms f true ts) ∧
      IsClean c true (encodeTerms f true ts) :=
  encodeTerms_valid (format_agrees h hc) ne kind

theorem decode_encodeTerms {ts : List Term} (ag : Agrees f c) (ne : ts ≠ [])
    (kind : ∀ t ∈ ts, t.compare.isNumeric = c.numeric) :
    decodeTerms f first (encodeTerms f first ts) = some (normalize f first ts, []) :=
  (decodeTerms_iff ag).2 ⟨_, by simp, (encodeTerms_valid ag ne kind).1⟩

/-! ## Two-octet peers: AS4_PATH and AS4_AGGREGATOR

RFC 6793 §4.2.3 and §6. -/

inductive Segment where
  | sequence (asns : List Nat)
  | set (asns : List Nat)
deriving DecidableEq

/-- A segment of a received AS4_PATH. -/
inductive As4Segment where
  | path (s : Segment)
  | confed (asns : List Nat)
deriving DecidableEq

/-- §6: discard AS_CONFED_SEQUENCE and AS_CONFED_SET, retaining every other
segment in order, including those after a confederation segment. -/
def survivingPath (p : List As4Segment) : List Segment :=
  p.filterMap fun
    | .path s => some s
    | .confed _ => none

/-- Model: skip confederation segments while walking AS4_PATH. -/
def discardConfed : List As4Segment → List Segment
  | [] => []
  | .path s :: rest => s :: discardConfed rest
  | .confed _ :: rest => discardConfed rest

/-- The number of AS numbers in a path, counted as in RFC 4271 §9.1.2.2: "an AS_SET
counts as 1, no matter how many ASes are in the set". -/
def asCount : List Segment → Nat
  | [] => 0
  | .sequence asns :: rest => asns.length + asCount rest
  | .set _ :: rest => 1 + asCount rest

inductive Hop where
  | as (asn : Nat)
  | set (asns : List Nat)
deriving DecidableEq

/-- The path as a list of counted positions, whatever its segmentation. -/
def hops : List Segment → List Hop
  | [] => []
  | .sequence asns :: rest => asns.map .as ++ hops rest
  | .set asns :: rest => .set asns :: hops rest

/-- §4.2.3 for one AS_PATH and AS4_PATH. -/
structure IsReconstructed (asPath as4Path result : List Segment) : Prop where
  /-- "If the number of AS numbers in the AS_PATH attribute is less than the
  number of AS numbers in the AS4_PATH attribute, then the AS4_PATH attribute
  SHALL be ignored". -/
  ignored : asCount asPath < asCount as4Path → result = asPath
  /-- Otherwise take "as many AS numbers and path segments as necessary from the
  leading part of the AS_PATH attribute", prepend them to the AS4_PATH, "so that
  the AS path information has a number of AS numbers identical to that of the
  AS_PATH attribute". -/
  built : asCount as4Path ≤ asCount asPath → ∃ lead trail,
    hops asPath = lead ++ trail ∧ hops result = lead ++ hops as4Path ∧
      asCount result = asCount asPath

/-- `AS_TRANS`, RFC 6793 §9. -/
def asTrans : Nat := 23456

structure Aggregator where
  asn : Nat
  address : Nat
deriving DecidableEq

structure Received where
  /-- The sender is an OLD (two-octet) BGP speaker. -/
  old : Bool
  asPath : List Segment
  as4Path : Option (List As4Segment)
  aggregator : Option Aggregator
  as4Aggregator : Option Aggregator

structure IsReconciled (r : Received) (path : List Segment) (aggregator : Option Aggregator) :
    Prop where
  /-- §6: attributes from a NEW speaker: "MUST discard the path attribute". -/
  new : r.old = false → path = r.asPath ∧ aggregator = r.aggregator
  /-- §4.2.3: with both aggregators and an AGGREGATOR that is not AS_TRANS, "the
  AS4_AGGREGATOR attribute and the AS4_PATH attribute SHALL be ignored". -/
  mismatch : ∀ a b, r.old = true → r.aggregator = some a → r.as4Aggregator = some b →
    a.asn ≠ asTrans → path = r.asPath ∧ aggregator = some a
  /-- Otherwise "the AS4_AGGREGATOR attribute SHALL be taken". -/
  trans : ∀ a b, r.old = true → r.aggregator = some a → r.as4Aggregator = some b →
    a.asn = asTrans → aggregator = some b
  plain : r.old = true → r.as4Aggregator = none → aggregator = r.aggregator
  /-- Otherwise the path is constructed "as in all other cases". -/
  built : ∀ p, r.old = true → r.as4Path = some p →
    (∀ a, r.aggregator = some a → r.as4Aggregator ≠ none → a.asn = asTrans) →
    IsReconstructed r.asPath (survivingPath p) path
  absent : r.as4Path = none → path = r.asPath

/-- Model: the first `k` counted positions, keeping segment boundaries. -/
def leading : Nat → List Segment → List Segment
  | 0, _ => []
  | _, [] => []
  | k + 1, .set asns :: rest => .set asns :: leading k rest
  | k + 1, .sequence asns :: rest =>
    if asns = [] then leading (k + 1) rest
    else .sequence (asns.take (k + 1)) :: leading (k + 1 - asns.length) rest

/-- Prepend, merging a sequence that ends `lead` with one that starts the rest. -/
def pushSegment (lead : List Segment) (s : Segment) : List Segment :=
  match lead.getLast?, s with
  | some (.sequence a), .sequence b => lead.dropLast ++ [.sequence (a ++ b)]
  | _, _ => lead ++ [s]

def reconstruct (asPath as4Path : List Segment) : List Segment :=
  if asCount asPath < asCount as4Path then asPath
  else as4Path.foldl pushSegment (leading (asCount asPath - asCount as4Path) asPath)

def reconcile (r : Received) : List Segment × Option Aggregator :=
  if r.old then
    let ignore := match r.aggregator, r.as4Aggregator with
      | some a, some _ => a.asn != asTrans
      | _, _ => false
    if ignore then (r.asPath, r.aggregator)
    else
      (match r.as4Path with
        | some p => reconstruct r.asPath (discardConfed p)
        | none => r.asPath,
       r.as4Aggregator <|> r.aggregator)
  else (r.asPath, r.aggregator)

theorem asCount_eq (p : List Segment) : asCount p = (hops p).length := by
  induction p with
  | nil => rfl
  | cons s rest ih => cases s <;> simp [asCount, hops, ih]; omega

theorem hops_append (p q : List Segment) : hops (p ++ q) = hops p ++ hops q := by
  induction p with
  | nil => rfl
  | cons s rest ih => cases s <;> simp [hops, ih]

theorem hops_leading (k : Nat) (p : List Segment) : hops (leading k p) = (hops p).take k := by
  fun_induction leading k p with
  | case1 => simp [hops]
  | case2 => simp [hops]
  | case3 k asns rest ih => simp [hops, ih]
  | case4 k rest ih => simp [hops, ih]
  | case5 k asns rest _ ih => simp [hops, ih, List.take_append, List.map_take]

theorem hops_push (lead : List Segment) (s : Segment) :
    hops (pushSegment lead s) = hops lead ++ hops [s] := by
  unfold pushSegment
  split
  · rename_i a b h
    obtain ⟨init, rfl⟩ := List.getLast?_eq_some_iff.1 h
    simp [hops_append, hops]
  · exact hops_append ..

theorem hops_foldl (q lead : List Segment) :
    hops (q.foldl pushSegment lead) = hops lead ++ hops q := by
  induction q generalizing lead with
  | nil => simp [hops]
  | cons s rest ih =>
    rw [List.foldl_cons, ih, hops_push, List.append_assoc, ← hops_append]; rfl

theorem reconstruct_valid (asPath as4Path : List Segment) :
    IsReconstructed asPath as4Path (reconstruct asPath as4Path) := by
  constructor
  · intro h; simp [reconstruct, h]
  · intro h
    let k := asCount asPath - asCount as4Path
    have e : hops (reconstruct asPath as4Path) = (hops asPath).take k ++ hops as4Path := by
      rw [reconstruct, ite_eq_right (by omega), hops_foldl, hops_leading]
    refine ⟨(hops asPath).take k, (hops asPath).drop k, by simp, e, ?_⟩
    rw [asCount_eq, e, List.length_append, List.length_take, ← asCount_eq, ← asCount_eq]
    omega

theorem discardConfed_eq (p : List As4Segment) : discardConfed p = survivingPath p := by
  unfold survivingPath
  induction p with
  | nil => rfl
  | cons s rest ih => cases s <;> simp [discardConfed, ih]

theorem reconcile_valid (r : Received) :
    IsReconciled r (reconcile r).1 (reconcile r).2 := by
  obtain ⟨old, asPath, as4Path, aggregator, as4Aggregator⟩ := r
  cases old <;> cases as4Path <;> cases aggregator <;> cases as4Aggregator <;>
    constructor <;> simp +contextual [reconcile, discardConfed_eq, reconstruct_valid] <;> split <;> rfl

/-! Axioms used by the results. `check.sh` accepts only Lean's standard three. -/

#print axioms decodePrefix_iff
#print axioms decodeNlri_iff
#print axioms encodePrefix_valid
#print axioms format_iff
#print axioms decodeComponent_iff
#print axioms encodeComponent_valid
#print axioms reserved_dscp_bits_unclean
#print axioms decode_encodeTerms
#print axioms discardConfed_eq
#print axioms reconcile_valid

end Wire
