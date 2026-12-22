import Aspa.Spec

/-! Properties of the verdict and of the reported hop, for every path and every
table. `Extends` adds ASPAs only for ASes that have none. -/

namespace Aspa

/-! ## The ramp bounds as existence statements -/

theorem endsMax_iff (t : Table) (x y : Asn) :
    endsMax (authorized t x y) = true ↔ ∃ s, t x = some s ∧ y ∉ s := by
  unfold authorized endsMax
  cases t x with
  | none => simp
  | some s => by_cases h : y ∈ s <;> simp [h]

theorem endsMin_iff (t : Table) (x y : Asn) :
    endsMin (authorized t x y) = true ↔ ∀ s, t x = some s → y ∉ s := by
  unfold authorized endsMin
  cases t x with
  | none => simp
  | some s => by_cases h : y ∈ s <;> simp [h]

theorem upRamp_spec (ends : Auth → Bool) (t : Table) (p : List Asn) :
    (upRamp ends t p = p.length ∧
      ∀ i, 1 ≤ i → i < p.length → ends (authorized t (as p i) (as p (i + 1))) = false) ∨
    (1 ≤ upRamp ends t p ∧ upRamp ends t p < p.length ∧
      ends (authorized t (as p (upRamp ends t p)) (as p (upRamp ends t p + 1))) = true ∧
      ∀ i, 1 ≤ i → i < p.length → ends (authorized t (as p i) (as p (i + 1))) = true →
        upRamp ends t p ≤ i) := by
  unfold upRamp
  cases h : (upEnds ends t p).min? with
  | none =>
    refine .inl ⟨rfl, fun i h₁ h₂ => ?_⟩
    simp only [List.min?_eq_none_iff, upEnds, List.filter_eq_nil_iff, List.mem_range'_1] at h
    simpa using h i (by omega)
  | some m =>
    rw [List.min?_eq_some_iff] at h
    simp only [upEnds, List.mem_filter, List.mem_range'_1] at h
    refine .inr ⟨by simp; omega, by simp; omega, h.1.2, fun i h₁ h₂ e => h.2 i ⟨by omega, e⟩⟩

theorem downRamp_spec (ends : Auth → Bool) (t : Table) (p : List Asn) :
    (downRamp ends t p = p.length ∧
      ∀ j, 2 ≤ j → j ≤ p.length → ends (authorized t (as p j) (as p (j - 1))) = false) ∨
    (∃ m, 2 ≤ m ∧ m ≤ p.length ∧ downRamp ends t p = p.length - m + 1 ∧
      ends (authorized t (as p m) (as p (m - 1))) = true ∧
      ∀ j, 2 ≤ j → j ≤ p.length → ends (authorized t (as p j) (as p (j - 1))) = true →
        j ≤ m) := by
  unfold downRamp
  cases h : (downEnds ends t p).max? with
  | none =>
    refine .inl ⟨rfl, fun j h₁ h₂ => ?_⟩
    simp only [List.max?_eq_none_iff, downEnds, List.filter_eq_nil_iff, List.mem_range'_1] at h
    simpa using h j (by omega)
  | some m =>
    rw [List.max?_eq_some_iff] at h
    simp only [downEnds, List.mem_filter, List.mem_range'_1] at h
    exact .inr ⟨m, by omega, by omega, rfl, h.1.2, fun j h₁ h₂ e => h.2 j ⟨by omega, e⟩⟩

/-- The pairs that make a sum of ramps shorter than the path: one pair for an
upstream path. For a downstream path, a pair in the up direction and, nearer to
the neighbor, a separate one in the down direction. -/
def Gap (ends : Auth → Bool) (d : Direction) (t : Table) (p : List Asn) : Prop :=
  match d with
  | .upstream => ∃ i, 1 ≤ i ∧ i < p.length ∧ ends (authorized t (as p i) (as p (i + 1))) = true
  | .downstream => ∃ i j, 1 ≤ i ∧ i + 1 < j ∧ j ≤ p.length ∧
      ends (authorized t (as p i) (as p (i + 1))) = true ∧
      ends (authorized t (as p j) (as p (j - 1))) = true

theorem ramps_lt_iff (ends : Auth → Bool) (d : Direction) (t : Table) (p : List Asn) :
    ramps ends d t p < p.length ↔ Gap ends d t p := by
  have up := upRamp_spec ends t p
  have down := downRamp_spec ends t p
  cases d with
  | upstream =>
    simp only [ramps, Gap]
    constructor
    · intro h
      rcases up with ⟨e, _⟩ | ⟨h₁, h₂, h₃, _⟩
      · omega
      · exact ⟨_, h₁, h₂, h₃⟩
    · rintro ⟨i, h₁, h₂, h₃⟩
      rcases up with ⟨_, no⟩ | ⟨_, h, _, _⟩
      · simp [no i h₁ h₂] at h₃
      · omega
  | downstream =>
    simp only [ramps, Gap]
    constructor
    · intro h
      rcases up with ⟨e, _⟩ | ⟨h₁, h₂, h₃, _⟩
      · omega
      rcases down with ⟨e, _⟩ | ⟨m, k₁, k₂, k₃, k₄, _⟩
      · omega
      exact ⟨_, m, h₁, by omega, k₂, h₃, k₄⟩
    · rintro ⟨i, j, h₁, h₂, h₃, hi, hj⟩
      rcases up with ⟨_, no⟩ | ⟨_, _, _, least⟩
      · simp [no i h₁ (by omega)] at hi
      rcases down with ⟨_, no⟩ | ⟨m, _, _, e, _, most⟩
      · simp [no j (by omega) h₃] at hj
      have := least i h₁ (by omega) hi
      have := most j (by omega) h₃ hj
      omega

theorem verifyRamps_invalid_iff (d : Direction) (t : Table) (p : List Asn) :
    verifyRamps d t p = .invalid ↔ Gap endsMax d t p := by
  rw [← ramps_lt_iff]
  unfold verifyRamps
  split
  · simp [*]
  · split <;> simp [*]

theorem Gap.mono {e₁ e₂ : Auth → Bool} {t₁ t₂ : Table} {d : Direction} {p : List Asn}
    (h : ∀ i k, 1 ≤ i → i ≤ p.length → (k = i + 1 ∧ k ≤ p.length ∨ k + 1 = i ∧ 1 ≤ k) →
      e₁ (authorized t₁ (as p i) (as p k)) = true → e₂ (authorized t₂ (as p i) (as p k)) = true)
    (g : Gap e₁ d t₁ p) : Gap e₂ d t₂ p := by
  cases d with
  | upstream =>
    obtain ⟨i, h₁, h₂, h₃⟩ := g
    exact ⟨i, h₁, h₂, h i _ h₁ (by omega) (.inl ⟨rfl, by omega⟩) h₃⟩
  | downstream =>
    obtain ⟨i, j, h₁, h₂, h₃, hi, hj⟩ := g
    exact ⟨i, j, h₁, h₂, h₃, h i _ h₁ (by omega) (.inl ⟨rfl, by omega⟩) hi,
      h j _ (by omega) h₃ (.inr ⟨by omega, by omega⟩) hj⟩

theorem max_gap_is_min_gap {d : Direction} {t : Table} {p : List Asn}
    (g : Gap endsMax d t p) : Gap endsMin d t p := by
  refine g.mono fun i k _ _ _ => ?_
  cases authorized t (as p i) (as p k) <;> simp [endsMax, endsMin]

theorem verifyRamps_valid_iff (d : Direction) (t : Table) (p : List Asn) :
    verifyRamps d t p = .valid ↔ ¬ Gap endsMin d t p := by
  have h := @max_gap_is_min_gap d t p
  rw [← ramps_lt_iff, ← ramps_lt_iff] at h
  rw [← ramps_lt_iff]
  unfold verifyRamps
  split
  · simp_all
  · split <;> simp [*]

/-! ## Added ASPAs -/

/-- `t'` has every ASPA of `t`, unchanged, and may have ASPAs for other ASes. -/
def Extends (t t' : Table) : Prop := ∀ x s, t x = some s → t' x = some s

/-- Invalid is final. -/
theorem invalid_final {t t' : Table} (h : Extends t t') {r : Relation} {n : Asn}
    {path : List Segment} : verify t r n path = .invalid → verify t' r n path = .invalid := by
  unfold verify
  split
  · simp only [verifyRamps_invalid_iff]
    refine Gap.mono fun i k _ _ _ => ?_
    simp only [endsMax_iff]
    exact fun ⟨s, hs, hk⟩ => ⟨s, h _ _ hs, hk⟩
  · simp

/-- Valid is final. -/
theorem valid_final {t t' : Table} (h : Extends t t') {r : Relation} {n : Asn}
    {path : List Segment} : verify t r n path = .valid → verify t' r n path = .valid := by
  unfold verify
  split
  · simp only [verifyRamps_valid_iff]
    refine mt (Gap.mono fun i k _ _ _ => ?_)
    simp only [endsMin_iff]
    exact fun hk s hs => hk s (h _ _ hs)
  · simp

/-- Give every AS of the path that has no ASPA the provider set `f x`. -/
def fill (t : Table) (p : List Asn) (f : Asn → List Asn) : Table := fun x =>
  match t x with
  | some s => some s
  | none => if x ∈ p then some (f x) else none

theorem fill_extends (t : Table) (p : List Asn) (f : Asn → List Asn) :
    Extends t (fill t p f) := by
  intro x s h
  simp [fill, h]

theorem fill_elsewhere (t : Table) (p : List Asn) (f : Asn → List Asn) {x : Asn} (h : x ∉ p) :
    fill t p f x = t x := by
  unfold fill
  split <;> simp [*]

theorem as_mem {p : List Asn} {i : Nat} (h₁ : 1 ≤ i) (h₂ : i ≤ p.length) : as p i ∈ p := by
  unfold as
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
  exact List.getElem_mem _

theorem mem_compress {a : Asn} : ∀ {l : List Asn}, a ∈ compress l ↔ a ∈ l
  | [] => by simp [compress]
  | [_] => by simp [compress]
  | x :: y :: l => by
    have ih := @mem_compress a (y :: l)
    unfold compress
    split
    · subst_vars
      rw [ih]
      simp
    · rw [List.mem_cons, ih, List.mem_cons (b := x)]

theorem mem_compressed {a : Asn} {path : List Segment} : a ∈ compressed path ↔ a ∈ asns path := by
  simp [compressed, mem_compress]

/-- No AS follows itself. -/
def Alternating : List Asn → Prop
  | a :: b :: l => a ≠ b ∧ Alternating (b :: l)
  | _ => True

theorem compress_head : ∀ (l : List Asn), (compress l).head? = l.head?
  | [] => rfl
  | [_] => rfl
  | x :: y :: l => by
    unfold compress
    split
    · subst_vars
      rw [compress_head (_ :: l)]
      rfl
    · rfl

theorem compress_alternating : ∀ (l : List Asn), Alternating (compress l)
  | [] => trivial
  | [_] => trivial
  | x :: y :: l => by
    have ih := compress_alternating (y :: l)
    have hd := compress_head (y :: l)
    unfold compress
    split
    · exact ih
    · cases h : compress (y :: l) with
      | nil => trivial
      | cons z m =>
        rw [h] at ih hd
        simp only [List.head?_cons, Option.some.injEq] at hd
        subst hd
        exact ⟨by assumption, ih⟩

theorem alternating_get : ∀ {l : List Asn}, Alternating l → ∀ i, (h : i + 1 < l.length) →
    l[i] ≠ l[i + 1]
  | [], _, _, h => by simp at h
  | [_], _, _, h => by simp at h
  | _ :: _ :: _, a, 0, _ => a.1
  | _ :: _ :: _, a, i + 1, h => alternating_get a.2 i (by simpa using h)

theorem neighbors_differ (path : List Segment) {i : Nat} (h₁ : 1 ≤ i)
    (h₂ : i < (compressed path).length) :
    as (compressed path) i ≠ as (compressed path) (i + 1) := by
  have len : (compressed path).length = (compress (asns path)).length := by simp [compressed]
  have differ := alternating_get (compress_alternating (asns path))
    ((compress (asns path)).length - 1 - i) (by omega)
  unfold as
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD,
    List.getElem?_eq_getElem (by omega), List.getElem?_eq_getElem (by omega)]
  simp only [compressed, List.getElem_reverse, Option.getD_some]
  intro e
  apply differ
  have shift : (compress (asns path)).length - 1 - i + 1 =
    (compress (asns path)).length - 1 - (i - 1) := by omega
  simp only [shift]
  exact e.symm

theorem gap_two {ends : Auth → Bool} {d : Direction} {t : Table} {p : List Asn}
    (g : Gap ends d t p) : 2 ≤ p.length := by
  cases d with
  | upstream => obtain ⟨i, _, _, _⟩ := g; omega
  | downstream => obtain ⟨i, j, _, _, _, _⟩ := g; omega

theorem unknown_iff {t : Table} {r : Relation} {n : Asn} {path : List Segment} :
    verify t r n path = .unknown ↔ wellFormedPath r n path = true ∧
      ¬ Gap endsMax r.direction t (compressed path) ∧
      Gap endsMin r.direction t (compressed path) := by
  have valid := verifyRamps_valid_iff r.direction t (compressed path)
  rw [← verifyRamps_invalid_iff, ← Classical.not_not (a := Gap endsMin _ _ _), ← valid]
  unfold verify
  split
  · cases verifyRamps r.direction t (compressed path) <;> simp [*]
  · simp [*]

/-- For every Unknown verdict, some ASPAs for ASes on the path that have none
make it Valid. AS 0 cannot be on a received path (RFC 7607). -/
theorem unknown_can_become_valid {t : Table} (wf : t.WellFormed) {r : Relation} {n : Asn}
    {path : List Segment} (no0 : 0 ∉ asns path) (h : verify t r n path = .unknown) :
    ∃ t', Extends t t' ∧ t'.WellFormed ∧ (∀ x, x ∉ asns path → t' x = t x) ∧
      verify t' r n path = .valid := by
  obtain ⟨wfp, noMax, min⟩ := unknown_iff.1 h
  have two := gap_two min
  refine ⟨fill t (compressed path) fun x => (compressed path).filter (· ≠ x),
    fun _ _ e => fill_extends _ _ _ _ _ e, ?_, ?_, ?_⟩
  · intro x s hs
    unfold fill at hs
    split at hs
    · next e => cases hs; exact wf x _ e
    · split at hs
      · cases hs
        have d := neighbors_differ path (i := 1) (by omega) (by omega)
        refine ⟨?_, by simp, fun z => ?_⟩
        · intro e
          simp only [List.filter_eq_nil_iff, decide_eq_true_eq, ne_eq, Decidable.not_not] at e
          exact d ((e _ (as_mem (by omega) (by omega))).trans
            (e _ (as_mem (by omega) (by omega))).symm)
        · exact absurd (mem_compressed.1 (List.mem_filter.1 z).1) no0
      · simp at hs
  · exact fun x hx => fill_elsewhere _ _ _ (mt mem_compressed.1 hx)
  · unfold verify
    rw [ite_eq_left wfp, verifyRamps_valid_iff]
    refine mt (Gap.mono fun i k h₁ h₂ hk => ?_) noMax
    have ik : as (compressed path) k ≠ as (compressed path) i := by
      rcases hk with ⟨rfl, _⟩ | ⟨rfl, _⟩
      · exact (neighbors_differ path h₁ (by omega)).symm
      · exact neighbors_differ path (by omega) (by omega)
    have kp : as (compressed path) k ∈ compressed path := as_mem (by omega) (by omega)
    have ip : as (compressed path) i ∈ compressed path := as_mem h₁ h₂
    simp only [endsMin_iff, endsMax_iff]
    intro ends
    cases e : t (as (compressed path) i) with
    | some s => exact ⟨s, rfl, ends s (fill_extends _ _ _ _ _ e)⟩
    | none =>
      have := ends ((compressed path).filter (· ≠ as (compressed path) i))
        (by simp only [fill, e, ite_eq_left ip])
      simp [kp, ik] at this

/-- For every Unknown verdict, some ASPAs for ASes on the path that have none
make it Invalid: AS 0 ASPAs do. There is no exception. -/
theorem unknown_can_become_invalid {t : Table} (wf : t.WellFormed) {r : Relation} {n : Asn}
    {path : List Segment} (no0 : 0 ∉ asns path) (h : verify t r n path = .unknown) :
    ∃ t', Extends t t' ∧ t'.WellFormed ∧ (∀ x, x ∉ asns path → t' x = t x) ∧
      verify t' r n path = .invalid := by
  obtain ⟨wfp, _, min⟩ := unknown_iff.1 h
  refine ⟨fill t (compressed path) fun _ => [0], fun _ _ e => fill_extends _ _ _ _ _ e, ?_, ?_, ?_⟩
  · intro x s hs
    unfold fill at hs
    split at hs
    · next e => cases hs; exact wf x _ e
    · split at hs
      · next hx =>
        cases hs
        refine ⟨by simp, fun z => ?_, fun _ => rfl⟩
        rw [List.mem_singleton] at z
        exact no0 (mem_compressed.1 (z ▸ hx))
      · simp at hs
  · exact fun x hx => fill_elsewhere _ _ _ (mt mem_compressed.1 hx)
  · unfold verify
    rw [ite_eq_left wfp, verifyRamps_invalid_iff]
    refine min.mono fun i k h₁ h₂ hk => ?_
    have kp : as (compressed path) k ∈ compressed path := as_mem (by omega) (by omega)
    have ip : as (compressed path) i ∈ compressed path := as_mem h₁ h₂
    simp only [endsMin_iff, endsMax_iff]
    intro ends
    cases e : t (as (compressed path) i) with
    | some s => exact ⟨s, fill_extends _ _ _ _ _ e, ends s e⟩
    | none =>
      refine ⟨[0], by simp only [fill, e, ite_eq_left ip], fun z => no0 (mem_compressed.1 ?_)⟩
      exact List.mem_singleton.1 z ▸ kp

/-- The verdict loses nothing: it is Valid, or Invalid, exactly when every
allowed set of further ASPAs gives that verdict. -/
theorem verdict_exact {t : Table} (wf : t.WellFormed) {r : Relation} {n : Asn}
    {path : List Segment} (v : Verdict) (hv : v ≠ .unknown) :
    verify t r n path = v ↔
      ∀ t', Extends t t' → t'.WellFormed → verify t' r n path = v := by
  refine ⟨fun h t' e _ => ?_, fun h => h t (fun _ _ => id) wf⟩
  cases v with
  | valid => exact valid_final e h
  | invalid => exact invalid_final e h
  | unknown => exact absurd rfl hv

/-! ## Repeated ASes and segments -/

theorem compress_repeat (x : Asn) (m : List Asn) :
    ∀ l, compress (l ++ x :: x :: m) = compress (l ++ x :: m)
  | [] => by simp [compress]
  | [a] => by
    have ih := compress_repeat x m []
    simp only [List.nil_append] at ih
    simp only [List.singleton_append]
    rw [compress.eq_3, ih, ← compress.eq_3]
  | a :: b :: l => by
    have ih := compress_repeat x m (b :: l)
    simp only [List.cons_append] at ih ⊢
    rw [compress.eq_3, ih, ← compress.eq_3]

/-- The verdict and the hop depend only on the ASNs in their order and on
whether there is an `AS_SET`, not on the division into segments. -/
theorem segmentation {t : Table} {r : Relation} {n : Asn} {p q : List Segment}
    (h : asns p = asns q) (s : hasSet p = hasSet q) :
    verify t r n p = verify t r n q ∧ invalidHop t r n p = invalidHop t r n q := by
  simp [verify, invalidHop, wellFormedPath, compressed, h, s]

/-- An AS that repeats itself changes neither the verdict nor the hop. -/
theorem repeated_as {t : Table} {r : Relation} {n x : Asn} {l m : List Asn} {p q : List Segment}
    (hp : asns p = l ++ x :: x :: m) (hq : asns q = l ++ x :: m) (s : hasSet p = hasSet q) :
    verify t r n p = verify t r n q ∧ invalidHop t r n p = invalidHop t r n q := by
  have : (l ++ x :: x :: m).head? = (l ++ x :: m).head? := by cases l <;> rfl
  simp [verify, invalidHop, wellFormedPath, compressed, hp, hq, s, compress_repeat, this]

/-! ## The reported hop -/

theorem upEnds_min {t : Table} {p : List Asn} {i : Nat} (h : (upEnds endsMax t p).min? = some i) :
    1 ≤ i ∧ i < p.length ∧ (∃ s, t (as p i) = some s ∧ as p (i + 1) ∉ s) ∧
      ∀ k, 1 ≤ k → k < i → ¬ ∃ s, t (as p k) = some s ∧ as p (k + 1) ∉ s := by
  rw [List.min?_eq_some_iff] at h
  simp only [upEnds, List.mem_filter, List.mem_range'_1, endsMax_iff] at h
  obtain ⟨⟨h₁, h₂⟩, h₃⟩ := h
  exact ⟨by omega, by omega, h₂, fun k k₁ k₂ e => by have := h₃ k ⟨by omega, e⟩; omega⟩

/-- In both directions, the reported pair is on the path, the customer has an
ASPA without that provider, and no pair nearer to the origin is ruled out. -/
theorem hop_is_ruled_out {t : Table} {r : Relation} {n x y : Asn} {path : List Segment}
    (h : invalidHop t r n path = some (x, y)) :
    ∃ i, 1 ≤ i ∧ i < (compressed path).length ∧
      x = as (compressed path) i ∧ y = as (compressed path) (i + 1) ∧
      (∃ s, t x = some s ∧ y ∉ s) ∧
      ∀ k, 1 ≤ k → k < i →
        ¬ ∃ s, t (as (compressed path) k) = some s ∧ as (compressed path) (k + 1) ∉ s := by
  simp only [invalidHop] at h
  split at h
  · simp only [Option.map_eq_some_iff, Prod.mk.injEq] at h
    obtain ⟨i, hi, rfl, rfl⟩ := h
    obtain ⟨h₁, h₂, h₃, h₄⟩ := upEnds_min hi
    exact ⟨i, h₁, h₂, rfl, rfl, h₃, h₄⟩
  · simp at h

/-- A hop is reported exactly when the ramps make the path Invalid, and not when
steps 1 to 3 do. -/
theorem hop_reported_iff {t : Table} {r : Relation} {n : Asn} {path : List Segment} :
    (invalidHop t r n path).isSome ↔
      wellFormedPath r n path = true ∧ verify t r n path = .invalid := by
  by_cases w : wellFormedPath r n path = true
  · simp only [invalidHop, verify, w, true_and, ite_true]
    split
    · next inv =>
      simp only [inv, iff_true, Option.isSome_map]
      rw [verifyRamps_invalid_iff] at inv
      obtain ⟨i, h₁, h₂, h₃⟩ : Gap endsMax .upstream t (compressed path) := by
        cases d : r.direction with
        | upstream => exact d ▸ inv
        | downstream =>
          rw [d] at inv
          obtain ⟨i, j, h₁, h₂, h₃, hi, _⟩ := inv
          exact ⟨i, h₁, by omega, hi⟩
      rw [Option.isSome_iff_ne_none, ne_eq, List.min?_eq_none_iff]
      refine List.ne_nil_of_mem (a := i) ?_
      simp only [upEnds, List.mem_filter, List.mem_range'_1]
      exact ⟨by omega, h₃⟩
    · next inv => simp [inv]
  · simp [invalidHop, w]

/-- A downstream path is Invalid exactly when its ASPAs rule out one pair in the
up direction and a separate pair, nearer to the neighbor, in the down direction.
The reported hop is the first of the former, so it is not the only cause. -/
theorem downstream_invalid_iff {t : Table} {n : Asn} {path : List Segment}
    (w : wellFormedPath .provider n path = true) :
    verify t .provider n path = .invalid ↔
      ∃ i j, 1 ≤ i ∧ i + 1 < j ∧ j ≤ (compressed path).length ∧
        (∃ s, t (as (compressed path) i) = some s ∧ as (compressed path) (i + 1) ∉ s) ∧
        ∃ s, t (as (compressed path) j) = some s ∧ as (compressed path) (j - 1) ∉ s := by
  simp only [verify, w, ite_true, verifyRamps_invalid_iff, Relation.direction, Gap, endsMax_iff]

/-- The downstream procedure is the more permissive one (section 6.4). -/
theorem downstream_invalid_upstream {t : Table} {n : Asn} {path : List Segment}
    (h : verify t .provider n path = .invalid) : verify t .customer n path = .invalid := by
  by_cases w : wellFormedPath .provider n path = true
  · have w' : wellFormedPath .customer n path = true := by simpa [wellFormedPath] using w
    obtain ⟨i, j, h₁, h₂, h₃, hi, _⟩ := (downstream_invalid_iff w).1 h
    simp only [verify, w', ite_true, verifyRamps_invalid_iff, Relation.direction, Gap, endsMax_iff]
    exact ⟨i, h₁, by omega, hi⟩
  · have w' : ¬ wellFormedPath .customer n path = true := by simpa [wellFormedPath] using w
    simp [verify, w']

/-! ## The pairwise walk -/

theorem as_succ (a : Asn) (p : List Asn) {i : Nat} (h : 1 ≤ i) : as (a :: p) (i + 1) = as p i := by
  obtain ⟨k, rfl⟩ : ∃ k, i = k + 1 := ⟨i - 1, by omega⟩
  simp [as]

theorem gap_cons (ends : Auth → Bool) (t : Table) (a b : Asn) (l : List Asn) :
    Gap ends .upstream t (a :: b :: l) ↔
      ends (authorized t a b) = true ∨ Gap ends .upstream t (b :: l) := by
  simp only [Gap, List.length_cons]
  constructor
  · rintro ⟨i, h₁, h₂, h₃⟩
    by_cases e : i = 1
    · subst e
      exact .inl h₃
    · obtain ⟨k, rfl⟩ : ∃ k, i = k + 1 := ⟨i - 1, by omega⟩
      rw [as_succ _ _ (by omega), as_succ _ _ (by omega)] at h₃
      exact .inr ⟨k, by omega, by omega, h₃⟩
  · rintro (h | ⟨i, h₁, h₂, h₃⟩)
    · exact ⟨1, by omega, by omega, h⟩
    · refine ⟨i + 1, by omega, by omega, ?_⟩
      rwa [as_succ _ _ (by omega), as_succ _ _ (by omega)]

theorem gap_short (ends : Auth → Bool) (t : Table) {p : List Asn} (h : p.length ≤ 1) :
    ¬ Gap ends .upstream t p := by
  rintro ⟨i, _, _, _⟩
  omega

/-- The walk's verdict in terms of the pairs. -/
theorem walk_verdict (t : Table) : ∀ (p : List Asn) (u : Bool),
    ((walk t u p).1 = .invalid ↔ Gap endsMax .upstream t p) ∧
    ((walk t u p).1 = .valid ↔ u = false ∧ ¬ Gap endsMin .upstream t p)
  | [], u => by cases u <;> simp [walk, gap_short]
  | [_], u => by cases u <;> simp [walk, gap_short]
  | a :: b :: l, u => by
    rw [gap_cons, gap_cons]
    cases h : authorized t a b with
    | providerPlus => simpa [walk, h, endsMax, endsMin] using walk_verdict t (b :: l) u
    | notProviderPlus => simp [walk, h, endsMax, endsMin]
    | noAttestation => simpa [walk, h, endsMax, endsMin] using walk_verdict t (b :: l) true

/-- The first pair that the ASPAs rule out, from the origin. -/
def firstRuledOut (t : Table) (p : List Asn) : Option (Asn × Asn) :=
  (upEnds endsMax t p).min?.map fun i => (as p i, as p (i + 1))

theorem upEnds_cons (t : Table) (a b : Asn) (l : List Asn) :
    upEnds endsMax t (a :: b :: l) =
      (if authorized t a b = .notProviderPlus then [1] else []) ++
        (upEnds endsMax t (b :: l)).map (1 + ·) := by
  unfold upEnds
  simp only [List.length_cons, Nat.add_sub_cancel]
  rw [List.range'_succ, ← List.map_add_range' (a := 1), List.filter_cons, List.filter_map]
  have rest : (List.range' 1 l.length).filter
      ((fun i => endsMax (authorized t (as (a :: b :: l) i) (as (a :: b :: l) (i + 1)))) ∘ (1 + ·)) =
      (List.range' 1 l.length).filter
        fun i => endsMax (authorized t (as (b :: l) i) (as (b :: l) (i + 1))) := by
    refine List.filter_congr fun i hi => ?_
    rw [List.mem_range'_1] at hi
    simp only [Function.comp, Nat.add_comm 1 i]
    rw [as_succ _ _ (by omega), as_succ _ _ (by omega)]
  rw [rest]
  by_cases h : authorized t a b = .notProviderPlus <;> simp [as, endsMax, h]

theorem firstRuledOut_cons (t : Table) (a b : Asn) (l : List Asn) :
    firstRuledOut t (a :: b :: l) =
      if authorized t a b = .notProviderPlus then some (a, b) else firstRuledOut t (b :: l) := by
  unfold firstRuledOut
  split
  · next h =>
    have : (upEnds endsMax t (a :: b :: l)).min? = some 1 := by
      rw [List.min?_eq_some_iff, upEnds_cons, ite_eq_left h]
      refine ⟨by simp, fun k hk => ?_⟩
      simp only [List.cons_append, List.nil_append, List.mem_cons, List.mem_map] at hk
      omega
    simp [this, as]
  · next h =>
    cases m : (upEnds endsMax t (b :: l)).min? with
    | none =>
      rw [List.min?_eq_none_iff] at m
      simp [upEnds_cons, h, m]
    | some i =>
      have : (upEnds endsMax t (a :: b :: l)).min? = some (i + 1) := by
        rw [upEnds_cons, ite_eq_right h, List.nil_append, List.min?_eq_some_iff]
        rw [List.min?_eq_some_iff] at m
        refine ⟨List.mem_map.2 ⟨i, m.1, by omega⟩, fun k hk => ?_⟩
        obtain ⟨j, hj, rfl⟩ := List.mem_map.1 hk
        have := m.2 j hj
        omega
      have i₁ := (upEnds_min m).1
      simp only [this, Option.map_some]
      rw [as_succ _ _ (by omega), as_succ _ _ (by omega)]

theorem walk_hop (t : Table) : ∀ (p : List Asn) (u : Bool), (walk t u p).2 = firstRuledOut t p
  | [], u => by simp [walk, firstRuledOut, upEnds]
  | [_], u => by simp [walk, firstRuledOut, upEnds]
  | a :: b :: l, u => by
    rw [firstRuledOut_cons]
    cases h : authorized t a b with
    | providerPlus => simpa [walk, h] using walk_hop t (b :: l) u
    | notProviderPlus => simp [walk, h]
    | noAttestation => simpa [walk, h] using walk_hop t (b :: l) true

/-- For every upstream path, the walk gives the verdict of the ramp procedure
and the same hop. -/
theorem walk_eq_ramps {t : Table} {r : Relation} {n : Asn} {path : List Segment}
    (d : r.direction = .upstream) (w : wellFormedPath r n path = true) :
    walk t false (compressed path) = (verify t r n path, invalidHop t r n path) := by
  have v := walk_verdict t (compressed path) false
  rw [← verifyRamps_invalid_iff, ← verifyRamps_valid_iff] at v
  have verdict : (walk t false (compressed path)).1 = verify t r n path := by
    simp only [verify, w, ite_true, d]
    revert v
    cases (walk t false (compressed path)).1 <;>
      cases verifyRamps .upstream t (compressed path) <;> simp
  refine Prod.ext verdict ?_
  rw [walk_hop]
  simp only [invalidHop, w, true_and, d, firstRuledOut]
  split
  · rfl
  · next inv =>
    rw [verifyRamps_invalid_iff] at inv
    rw [Option.map_eq_none_iff, List.min?_eq_none_iff, List.eq_nil_iff_forall_not_mem]
    intro i hi
    simp only [upEnds, List.mem_filter, List.mem_range'_1] at hi
    exact inv ⟨i, by omega, by omega, hi.2⟩

end Aspa
