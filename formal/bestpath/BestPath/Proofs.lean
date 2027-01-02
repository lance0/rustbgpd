import BestPath.Spec

/-! Properties of the decision order, and the one case where a stronger claim
would be false: see `same_as_med_is_cyclic`. Two handles of one endpoint are
ordered by their handle, as `superseded_handles_order` records. -/

namespace BestPath
open Std

/-! ## The comparison is a total preorder -/

/-- Reflexive, oriented and transitive, for any list of steps. -/
instance cmp_total_preorder (ss : List Step) : TransCmp (cmp ss) where
  eq_swap {a b} := by
    induction ss with
    | nil => rfl
    | cons s ss ih =>
      simp only [cmp, Ordering.swap_then, ← ih]
      rw [← OrientedOrd.eq_swap]
  isLE_trans {a b c} h₁ h₂ := by
    induction ss with
    | nil => rfl
    | cons s ss ih =>
      simp only [cmp, Ordering.isLE_then_iff_or] at *
      rcases h₁ with h₁ | ⟨h₁, k₁⟩ <;> rcases h₂ with h₂ | ⟨h₂, k₂⟩
      · exact .inl (TransCmp.lt_trans h₁ h₂)
      · exact .inl (TransCmp.lt_of_lt_of_eq h₁ h₂)
      · exact .inl (TransCmp.lt_of_eq_of_lt h₁ h₂)
      · exact .inr ⟨TransCmp.eq_trans h₁ h₂, ih k₁ k₂⟩

/-- The same statement without the type class, for the real decision order. -/
theorem order_total_preorder (f : Family) (validation orr : Bool) (a b c : Route) :
    let le a b := (cmp (order f validation orr) a b).isLE
    le a a ∧ (le a b ∨ le b a) ∧ (le a b → le b c → le a c) := by
  refine ⟨ReflCmp.isLE_rfl, ?_, TransCmp.isLE_trans⟩
  have h : cmp (order f validation orr) b a = (cmp (order f validation orr) a b).swap := OrientedCmp.eq_swap
  simp only [h]
  cases cmp (order f validation orr) a b <;> simp

/-! ## The final tie-break -/

theorem cmp_eq_iff (ss : List Step) (a b : Route) :
    cmp ss a b = .eq ↔ ∀ s ∈ ss, a.key s = b.key s := by
  induction ss with
  | nil => simp [cmp]
  | cons s ss ih => simp [cmp, ih]

theorem Endpoint.key_injective {a b : Endpoint} (h : a.key = b.key) : a = b := by
  obtain ⟨v6, addr, interface⟩ := a
  obtain ⟨v6', addr', interface'⟩ := b
  have ofNat_inj : ∀ x y : List Nat, x.map Int.ofNat = y.map Int.ofNat → x = y := fun _ _ h =>
    (List.map_inj_right (fun _ _ h => Int.ofNat.inj h)).mp h
  simp only [Endpoint.key, List.cons.injEq] at h
  obtain ⟨hv, ha, hi⟩ := h
  have hv : v6 = v6' := by cases v6 <;> cases v6' <;> simp_all
  have ha : addr = addr' := by omega
  subst hv ha
  cases interface <;> cases interface' <;> simp_all
  exact ofNat_inj _ _ hi

theorem cmp_order_append (ss ts : List Step) (a b : Route) :
    cmp (ss ++ ts) a b = (cmp ss a b).then (cmp ts a b) := by
  induction ss with
  | nil => rfl
  | cons s ss ih => simp [cmp, ih, Ordering.then_assoc]

/-- Only two paths with one endpoint, path identifier and handle can tie. -/
theorem tie_same_identity {f : Family} {validation orr : Bool} {a b : Route}
    (h : cmp (order f validation orr) a b = .eq) :
    a.endpoint = b.endpoint ∧ a.pathId = b.pathId ∧ a.handle = b.handle := by
  rw [cmp_eq_iff] at h
  have hp := h .peer (by simp [order])
  have hi := h .pathId (by simp [order])
  have hh := h .handle (by simp [order])
  simp only [Route.key, List.cons.injEq, and_true] at hp hi hh
  exact ⟨Endpoint.key_injective hp, by omega, by omega⟩

/-- When every earlier step ties, the endpoint decides, then the path
identifier, then the stable handle of two live neighbors on one endpoint. -/
theorem final_tie_break {f : Family} {validation orr : Bool} {a b : Route}
    (h : ∀ s ∈ order f validation orr, s ≠ .peer → s ≠ .pathId → s ≠ .handle → a.key s = b.key s) :
    cmp (order f validation orr) a b =
      (compare a.endpoint.key b.endpoint.key).then
        ((compare (a.pathId : Int) b.pathId).then (compare (a.handle : Int) b.handle)) := by
  have split : ∃ ss, order f validation orr = ss ++ [.peer, .pathId, .handle] ∧
      .peer ∉ ss ∧ .pathId ∉ ss ∧ .handle ∉ ss := by
    refine ⟨(order f validation orr).dropLast.dropLast.dropLast, ?_⟩
    cases f <;> cases validation <;> cases orr <;> decide
  obtain ⟨ss, hs, hp, hi, hh⟩ := split
  have hss : cmp ss a b = .eq := (cmp_eq_iff ..).mpr fun s hm =>
    h s (by simp [hs, hm]) (fun e => hp (e ▸ hm)) (fun e => hi (e ▸ hm))
      (fun e => hh (e ▸ hm))
  rw [hs, cmp_order_append, hss]
  have single (x y : Int) : compare [x] [y] = compare x y := by
    simp only [List.compare_eq_compareLex, List.compareLex_cons_cons, List.compareLex_nil_nil]
    exact Ordering.then_eq
  simp [cmp, Route.key, single]

/-- For two IPv4 neighbors that is the numerically lower address. -/
theorem lower_address_wins {f : Family} {validation orr : Bool} {a b : Route}
    (h : ∀ s ∈ order f validation orr, s ≠ .peer → s ≠ .pathId → s ≠ .handle → a.key s = b.key s)
    (ha : a.endpoint.v6 = b.endpoint.v6) (hlt : a.endpoint.addr < b.endpoint.addr) :
    cmp (order f validation orr) a b = .lt := by
  rw [final_tie_break h]
  have : compare (a.endpoint.addr : Int) (b.endpoint.addr : Int) = .lt :=
    Int.compare_eq_lt.mpr (by omega)
  simp [Endpoint.key, List.compare_eq_compareLex, ha, this]

/-- For two paths of one neighbor it is the lower path identifier. -/
theorem lower_path_id_wins {f : Family} {validation orr : Bool} {a b : Route}
    (h : ∀ s ∈ order f validation orr, s ≠ .peer → s ≠ .pathId → s ≠ .handle → a.key s = b.key s)
    (he : a.endpoint = b.endpoint) (hlt : a.pathId < b.pathId) :
    cmp (order f validation orr) a b = .lt := by
  rw [final_tie_break h, he]
  have hp : compare (a.pathId : Int) (b.pathId : Int) = .lt :=
    Int.compare_eq_lt.mpr (by omega)
  simp [hp]

/-- Two handles of one endpoint with the same path identifier order by the
lower stable handle. -/
theorem lower_handle_wins {f : Family} {validation orr : Bool} {a b : Route}
    (h : ∀ s ∈ order f validation orr, s ≠ .peer → s ≠ .pathId → s ≠ .handle → a.key s = b.key s)
    (he : a.endpoint = b.endpoint) (hi : a.pathId = b.pathId) (hlt : a.handle < b.handle) :
    cmp (order f validation orr) a b = .lt := by
  rw [final_tie_break h, he, hi]
  have hh : compare (a.handle : Int) (b.handle : Int) = .lt :=
    Int.compare_eq_lt.mpr (by omega)
  simp [hh]


/-! ## Ordinary GR staleness does not affect rank -/

theorem key_stale_neutral (s : Step) (r : Route) (b : Bool) :
    ({ r with stale := b } : Route).key s = r.key s := by
  cases s <;>
    simp [Route.key, Route.leastPreferred, Route.leastPreferredTier,
      Route.asPathLen, Route.identifier]

theorem cmp_key_eq {a a' b b' : Route} (ss : List Step)
    (ha : ∀ s, a'.key s = a.key s) (hb : ∀ s, b'.key s = b.key s) :
    cmp ss a' b' = cmp ss a b := by
  induction ss with
  | nil => rfl
  | cons s ss ih =>
    simp only [cmp, ha s, hb s, ih]

/-- Changing either route's ordinary GR-stale flag leaves every comparison
unchanged, including when the flag is set on only one side. -/
theorem cmp_stale_neutral (f : Family) (validation orr : Bool) (a b : Route) (sa sb : Bool) :
    cmp (order f validation orr) { a with stale := sa } { b with stale := sb } =
      cmp (order f validation orr) a b :=
  cmp_key_eq (order f validation orr) (fun s => key_stale_neutral s a sa)
    (fun s => key_stale_neutral s b sb)

theorem best_stale_neutral (f : Family) (validation orr : Bool) (l : List Route) (b : Bool) :
    best (order f validation orr) (l.map fun r => { r with stale := b }) =
      (best (order f validation orr) l).map fun r => { r with stale := b } := by
  have fold : ∀ (rs : List Route) (x : Route),
      (rs.map fun r => { r with stale := b }).foldl
          (fun acc r => if cmp (order f validation orr) r acc = .lt then r else acc)
          { x with stale := b } =
        { (rs.foldl
          (fun acc r => if cmp (order f validation orr) r acc = .lt then r else acc) x)
          with stale := b } := by
    intro rs
    induction rs with
    | nil => intro x; rfl
    | cons y rs ih =>
      intro x
      simp only [List.map_cons, List.foldl_cons]
      have hcmp : cmp (order f validation orr) { y with stale := b } { x with stale := b } =
          cmp (order f validation orr) y x :=
        cmp_stale_neutral f validation orr y x b b
      rw [hcmp]
      by_cases h : cmp (order f validation orr) y x = .lt
      · simp only [h, ite_true]
        exact ih y
      · simp only [h, ite_false]
        exact ih x
  cases l with
  | nil => simp [best]
  | cons x rs =>
    simp only [best, List.map_cons]
    rw [fold rs x]
    rfl

/-- Two routes that are not least preferred tie at that step, whatever
their ordinary GR-stale flags. -/
theorem not_least_preferred_key_eq {a b : Route} (ha : ¬ a.leastPreferred)
    (hb : ¬ b.leastPreferred) :
    a.key .leastPreferred = b.key .leastPreferred := by
  simp [Route.key, Route.leastPreferredTier, ha, hb]

/-- A GR-stale route and a fresh route that tie on every earlier step reach the
same endpoint, path identifier and handle tie-break as two fresh routes. -/
theorem stale_tie_break_matches_fresh {f : Family} {validation orr : Bool} {a b : Route}
    (ha : ¬ a.leastPreferred) (hb : ¬ b.leastPreferred)
    (h : ∀ s ∈ order f validation orr, s ≠ .leastPreferred → s ≠ .peer → s ≠ .pathId →
      s ≠ .handle → a.key s = b.key s) :
    cmp (order f validation orr) a b =
      (compare a.endpoint.key b.endpoint.key).then
        ((compare (a.pathId : Int) b.pathId).then (compare (a.handle : Int) b.handle)) := by
  apply final_tie_break
  intro s hs hp hi hh
  by_cases hl : s = .leastPreferred
  · subst hl
    exact not_least_preferred_key_eq ha hb
  · exact h s hs hl hp hi hh

private def sample : Route where
  handle := 1; endpoint := ⟨false, 0x0a000001, none⟩; pathId := 0; kind := .ebgp; routerId := 1
  stale := false; llgrStale := false; llgrCommunity := false; rpki := .notFound; aspa := .unknown
  localPref := none; asPath := none; origin := none; med := none; originatorId := none
  clusterList := none; cost := none; srv6Usable := true; listed := false

/-! ## Validation states do not affect rank unless the operator asks -/

/-- What an RPKI cache can change about a route: only its two verdicts. -/
def Route.revalidated (r : Route) (rpki : Route → Rpki) (aspa : Route → Aspa) : Route :=
  { r with rpki := rpki r, aspa := aspa r }

/-- With `rank_by_validation` off, any change of any candidate's verdicts leaves
the selected route in place: a cache that connects, changes or disappears moves
no best path. -/
theorem best_validation_neutral (f : Family) (orr : Bool) (l : List Route)
    (rpki : Route → Rpki) (aspa : Route → Aspa) :
    best (order f false orr) (l.map (·.revalidated rpki aspa)) =
      (best (order f false orr) l).map (·.revalidated rpki aspa) := by
  have hcmp : ∀ a b : Route,
      cmp (order f false orr) (a.revalidated rpki aspa) (b.revalidated rpki aspa) =
        cmp (order f false orr) a b := by
    intro a b
    simp [order, cmp, cmp_order_append, Route.revalidated, Route.key, Route.leastPreferredTier,
      Route.leastPreferred, Route.asPathLen, Route.identifier]
    cases f <;> cases orr <;> rfl
  have fold : ∀ (rs : List Route) (x : Route),
      (rs.map (·.revalidated rpki aspa)).foldl
          (fun acc r => if cmp (order f false orr) r acc = .lt then r else acc)
          (x.revalidated rpki aspa) =
        (rs.foldl (fun acc r => if cmp (order f false orr) r acc = .lt then r else acc)
          x).revalidated rpki aspa := by
    intro rs
    induction rs with
    | nil => intro x; rfl
    | cons y rs ih =>
      intro x
      simp only [List.map_cons, List.foldl_cons, hcmp]
      split <;> exact ih _
  cases l with
  | nil => rfl
  | cons x rs => simp only [best, List.map_cons, Option.map_some, fold rs x]

/-- With it on, a proven difference decides before `LOCAL_PREF`. -/
theorem validation_ranks_before_local_pref : ∃ a b : Route,
    a.rpki = .valid ∧ b.rpki = .invalid ∧ ∀ orr,
      cmp (order .unicast true orr) a b = .lt ∧ cmp (order .unicast false orr) a b = .gt :=
  ⟨{ sample with rpki := .valid }, { sample with handle := 2, rpki := .invalid, localPref := some 200 }, rfl, rfl, by
    intro orr; cases orr <;> decide⟩

/-! ## LLGR stale paths remain least preferred -/

/-- A locally LLGR-stale path and a path carrying the received `LLGR_STALE`
community are both least preferred. -/
theorem llgr_stale_least_preferred (r : Route) (h : r.llgrStale) : r.leastPreferred := by
  simp [Route.leastPreferred, h]

theorem llgr_community_least_preferred (r : Route) (h : r.llgrCommunity) :
    r.leastPreferred := by
  simp [Route.leastPreferred, h]

/-- A least-preferred path loses to a path that is not least preferred, unless it
is a local route for a prefix in `[[networks]]`. -/
theorem least_preferred_loses {f : Family} {validation orr : Bool} {a b : Route}
    (hc : ¬ a.listed) (ha : a.leastPreferred) (hb : ¬ b.leastPreferred) :
    cmp (order f validation orr) b a = .lt := by
  have h01 : compare (0 : Int) 1 = .lt := by decide
  by_cases h : b.listed <;> cases f <;>
    simp [order, cmp, Route.key, Route.leastPreferredTier, h, hc, ha, hb, h01]

/-- A locally LLGR-stale path loses to a path that is neither locally LLGR-stale nor carrying `LLGR_STALE`. -/
theorem llgr_stale_loses {f : Family} {validation orr : Bool} {a b : Route}
    (hn : ¬ a.listed) (ha : a.llgrStale) (hb : ¬ b.llgrStale) (hc : ¬ b.llgrCommunity) :
    cmp (order f validation orr) b a = .lt :=
  least_preferred_loses hn (llgr_stale_least_preferred a ha)
    (by simp [Route.leastPreferred, hb, hc])

/-- A path carrying only the received `LLGR_STALE` community loses to a path
without least-preferred state. -/
theorem llgr_community_loses {f : Family} {validation orr : Bool} {a b : Route}
    (hn : ¬ a.listed) (ha : a.llgrCommunity) (hb : ¬ b.llgrStale) (hc : ¬ b.llgrCommunity) :
    cmp (order f validation orr) b a = .lt :=
  least_preferred_loses hn (llgr_community_least_preferred a ha)
    (by simp [Route.leastPreferred, hb, hc])

/-- When both paths are least preferred, the other steps decide between them. -/
theorem least_preferred_tie_falls_through {f : Family} {validation orr : Bool} {a b : Route}
    (ha : a.leastPreferred) (hb : b.leastPreferred) :
    cmp (order f validation orr) a b =
      cmp ((order f validation orr).filter (· ≠ .leastPreferred)) a b := by
  cases f <;> cases validation <;> cases orr <;>
    simp [order, cmp, Route.key, Route.leastPreferredTier, ha, hb]

/-! ## Selection returns a minimum, whatever the arrival order -/

def IsBest (ss : List Step) (l : List Route) (b : Route) : Prop :=
  b ∈ l ∧ ∀ r ∈ l, (cmp ss b r).isLE

theorem best_isBest {ss : List Step} {l : List Route} {b : Route} (h : best ss l = some b) :
    IsBest ss l b := by
  have fold : ∀ (l : List Route) (x : Route),
      IsBest ss (x :: l) (l.foldl (fun b r => if cmp ss r b = .lt then r else b) x) := by
    intro l
    induction l with
    | nil => intro x; exact ⟨by simp, by simp [ReflCmp.isLE_rfl]⟩
    | cons y l ih =>
      intro x
      simp only [List.foldl_cons]
      by_cases hlt : cmp ss y x = .lt
      · obtain ⟨hm, hle⟩ := ih y
        simp only [hlt, ite_true]
        refine ⟨List.mem_cons_of_mem _ hm, fun r hr => ?_⟩
        rcases List.mem_cons.mp hr with rfl | hr
        · exact TransCmp.isLE_trans (hle y (by simp)) (by simp [hlt])
        · exact hle r hr
      · obtain ⟨hm, hle⟩ := ih x
        simp only [hlt, ite_false]
        refine ⟨by grind, fun r hr => ?_⟩
        rcases List.mem_cons.mp hr with rfl | hr
        · exact hle _ (by simp)
        rcases List.mem_cons.mp hr with rfl | hr
        · refine TransCmp.isLE_trans (hle x (by simp)) ?_
          have : cmp ss x r = (cmp ss r x).swap := OrientedCmp.eq_swap
          rw [this]
          cases hc : cmp ss r x <;> simp_all
        · exact hle r (by simp [hr])
  cases l with
  | nil => simp [best] at h
  | cons x l => simp only [best, Option.some.injEq] at h; exact h ▸ fold l x

theorem best_eq_none {ss : List Step} {l : List Route} : best ss l = none ↔ l = [] := by
  cases l <;> simp [best]

/-- Any two minima tie, so the rank of the winner never depends on order. -/
theorem isBest_tie {ss : List Step} {l l' : List Route} {a b : Route}
    (hm : ∀ r, r ∈ l ↔ r ∈ l') (ha : IsBest ss l a) (hb : IsBest ss l' b) :
    cmp ss a b = .eq :=
  OrientedCmp.isLE_antisymm (ha.2 b ((hm b).mpr hb.1)) (hb.2 a ((hm a).mp ha.1))

/-- No two candidates share the same handle and path identifier. -/
def Distinct (l : List Route) : Prop :=
  ∀ a ∈ l, ∀ b ∈ l, a.id = b.id → a = b

theorem isBest_unique {f : Family} {validation orr : Bool} {l : List Route} {a b : Route}
    (hd : Distinct l) (ha : IsBest (order f validation orr) l a) (hb : IsBest (order f validation orr) l b) : a = b :=
  have ⟨_, hi, hh⟩ := tie_same_identity (isBest_tie (fun _ => Iff.rfl) ha hb)
  hd a ha.1 b hb.1 (Prod.ext hh hi)

/-- Permuting the candidates selects the same route. -/
theorem best_order_independent {f : Family} {validation orr : Bool} {l l' : List Route}
    (hd : Distinct l) (hp : l.Perm l') : best (order f validation orr) l = best (order f validation orr) l' := by
  cases ha : best (order f validation orr) l with
  | none => rw [best_eq_none] at ha; subst ha; simp [List.nil_perm.mp hp, best]
  | some a =>
    cases hb : best (order f validation orr) l' with
    | none => rw [best_eq_none] at hb; subst hb; simp [List.perm_nil.mp hp, best] at ha
    | some b =>
      have hb := best_isBest hb
      exact congrArg some <| isBest_unique hd (best_isBest ha)
        ⟨hp.mem_iff.mpr hb.1, fun r hr => hb.2 r (hp.mem_iff.mp hr)⟩

/-! ## Local routes for a prefix in `[[networks]]` win -/

/-- Over every route without that mark, whatever the attributes. -/
theorem listed_wins {validation orr : Bool} {a b : Route}
    (ha : a.listed) (hb : ¬ b.listed) :
    cmp (order .unicast validation orr) a b = .lt := by
  have h01 : compare (0 : Int) 1 = .lt := by decide
  simp [order, cmp, Route.key, ha, hb, h01]

/-- While a prefix has a configured route, only a local route can be best. -/
theorem configured_best_is_local {validation orr : Bool} {l : List Route} {c b : Route}
    (hc : c ∈ l) (hk : c.configured)
    (hb : best (order .unicast validation orr) (mark l) = some b) : b.kind = .local := by
  have ⟨hm, hle⟩ := best_isBest hb
  obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hm
  have hany : l.any (·.configured) = true := List.any_eq_true.mpr ⟨c, hc, hk⟩
  have hlocal : c.kind = .local := by
    simp only [Route.configured, Bool.and_eq_true, decide_eq_true_eq] at hk
    exact hk.1
  cases hkind : r.kind
  case «local» => simp
  all_goals
    have hlt := listed_wins (validation := validation) (orr := orr)
      (a := { c with listed := c.kind = .local && l.any (·.configured) })
      (b := { r with listed := r.kind = .local && l.any (·.configured) })
      (by simp [hlocal, hany]) (by simp [hkind])
    have := hle _ (List.mem_map.mpr ⟨c, hc, rfl⟩)
    rw [OrientedCmp.eq_swap (cmp := cmp (order .unicast validation orr)), hlt] at this
    simp at this

/-- Marking only the configured route would not do: an injected route can beat
it and lose to a received one, so the three would form a cycle. -/
theorem marking_only_configured_is_cyclic : ∃ configured injected received : Route,
    configured.configured ∧ injected.kind = .local ∧ received.kind ≠ .local ∧
      let lt a b := cmp (order .unicast false false) a b = .lt
      lt injected { configured with listed := false } ∧ lt configured received ∧
        lt received injected :=
  ⟨{ sample with kind := .local, pathId := 4294967295, listed := true },
    { sample with kind := .local }, { sample with handle := 2, localPref := some 200 },
    by decide, rfl, by decide, by decide⟩

/-! ## The stored-best shortcut -/

/-- An UPDATE that leaves the stored best alone needs only the challengers: at
least the paths it announced, at most the paths now held. Unicast passes every
path of the sending neighbor, VPN and labeled unicast the changed paths, and a
withdraw-only UPDATE passes none. -/
theorem challenge_isBest {f : Family} {validation orr : Bool} {l ch : List Route} {u : Update} {stored : Route}
    (hs : IsBest (order f validation orr) (l.filter (eligible f)) stored)
    (hu : ¬ u.touches stored.id)
    (hlow : ∀ r ∈ u.announce, eligible f r → r ∈ ch)
    (hhigh : ∀ r ∈ ch, r ∈ (u.apply l).filter (eligible f)) :
    IsBest (order f validation orr) ((u.apply l).filter (eligible f)) (challenge (order f validation orr) stored ch) := by
  have hm : stored ∈ (u.apply l).filter (eligible f) := by
    have := hs.1
    simp only [Update.apply, List.mem_filter, List.mem_append] at this ⊢
    exact ⟨.inl ⟨this.1, by simpa using hu⟩, this.2⟩
  have hc : ∀ r ∈ (u.apply l).filter (eligible f), r ∈ l.filter (eligible f) ∨ r ∈ ch := by
    intro r hr
    simp only [Update.apply, List.mem_filter, List.mem_append] at hr ⊢
    rcases hr with ⟨hr | hr, he⟩
    · exact .inl ⟨hr.1, he⟩
    · exact .inr (hlow r hr he)
  unfold challenge
  cases hb : best (order f validation orr) ch with
  | none =>
    rw [best_eq_none] at hb
    subst hb
    exact ⟨hm, fun r hr => hs.2 r ((hc r hr).resolve_right (by simp))⟩
  | some c =>
    have hb := best_isBest hb
    by_cases hlt : cmp (order f validation orr) c stored = .lt
    · simp only [hlt, ite_true]
      refine ⟨hhigh c hb.1, fun r hr => ?_⟩
      rcases hc r hr with hr | hr
      · exact TransCmp.isLE_trans (by simp [hlt]) (hs.2 r hr)
      · exact hb.2 r hr
    · simp only [hlt, ite_false]
      refine ⟨hm, fun r hr => ?_⟩
      rcases hc r hr with hr | hr
      · exact hs.2 r hr
      · refine TransCmp.isLE_trans ?_ (hb.2 r hr)
        have : cmp (order f validation orr) stored c = (cmp (order f validation orr) c stored).swap := OrientedCmp.eq_swap
        rw [this]
        cases hc : cmp (order f validation orr) c stored <;> simp_all

/-- So the shortcut selects what a full scan selects. -/
theorem challenge_eq_full_scan {f : Family} {validation orr : Bool} {l ch : List Route} {u : Update}
    {stored : Route} (hd : Distinct (u.apply l))
    (hs : best (order f validation orr) (l.filter (eligible f)) = some stored)
    (hu : ¬ u.touches stored.id)
    (hlow : ∀ r ∈ u.announce, eligible f r → r ∈ ch)
    (hhigh : ∀ r ∈ ch, r ∈ (u.apply l).filter (eligible f)) :
    best (order f validation orr) ((u.apply l).filter (eligible f)) =
      some (challenge (order f validation orr) stored ch) := by
  have h := challenge_isBest (best_isBest hs) hu hlow hhigh
  cases hb : best (order f validation orr) ((u.apply l).filter (eligible f)) with
  | none => rw [best_eq_none] at hb; rw [hb] at h; exact absurd h.1 (by simp)
  | some b =>
    refine congrArg some (isBest_unique ?_ (best_isBest hb) h)
    exact fun a ha b hb => hd a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1

/-! ## Where `Distinct` comes from -/

def run (us : List Update) : List Route := us.foldl (fun l u => u.apply l) []

/-- Any history of UPDATEs leaves distinct candidates, if no UPDATE announces a
path twice. Two handles of one endpoint are ordered by their handle after the
path identifier, so they need not share an endpoint assumption. -/
theorem run_distinct {us : List Update}
    (hu : ∀ u ∈ us, ∀ a ∈ u.announce, ∀ b ∈ u.announce, a.id = b.id → a = b) :
    Distinct (run us) := by
  let Known (r : Route) := ∃ u ∈ us, r ∈ u.announce
  have step : ∀ (vs : List Update) (l : List Route), (∀ v ∈ vs, v ∈ us) →
      (∀ r ∈ l, Known r) → (∀ a ∈ l, ∀ b ∈ l, a.id = b.id → a = b) →
      let l' := vs.foldl (fun l u => u.apply l) l
      (∀ r ∈ l', Known r) ∧ (∀ a ∈ l', ∀ b ∈ l', a.id = b.id → a = b) := by
    intro vs
    induction vs with
    | nil => intro l _ hk hd; exact ⟨hk, hd⟩
    | cons v vs ih =>
      intro l hv hk hd
      have hvm := hv v (by simp)
      refine ih (v.apply l) (fun w hw => hv w (by simp [hw])) ?_ ?_
      · intro r hr
        rcases List.mem_append.mp hr with hr | hr
        · exact hk r (List.mem_filter.mp hr).1
        · exact ⟨v, hvm, hr⟩
      · have clash : ∀ a ∈ l.filter (fun r => ¬ v.touches r.id), ∀ b ∈ v.announce, a.id ≠ b.id := by
          intro a ha b hb he
          have := (List.mem_filter.mp ha).2
          simp only [decide_eq_true_eq] at this
          exact this (.inr (he ▸ List.mem_map_of_mem hb))
        intro a ha b hb he
        rcases List.mem_append.mp ha with ha | ha <;> rcases List.mem_append.mp hb with hb | hb
        · exact hd a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 he
        · exact absurd he (clash a ha b hb)
        · exact absurd he.symm (clash b hb a ha)
        · exact hu v hvm a ha b hb he
  have ⟨_, hd⟩ := step us [] (fun _ h => h) (by simp) (by simp)
  intro a ha b hb hid
  exact hd a ha b hb hid

/-! ## What does not hold -/

/-- Two live handles on one endpoint (a superseded session and its successor)
are ordered by the immutable handle after the path identifier: the lower
handle wins in either arrival order. -/
theorem superseded_handles_order : ∃ a b : Route,
    a.handle ≠ b.handle ∧ a.endpoint = b.endpoint ∧ a.pathId = b.pathId ∧ ∀ f validation orr,
      cmp (order f validation orr) a b = .lt ∧ cmp (order f validation orr) b a = .gt ∧
      best (order f validation orr) [a, b] = some a ∧ best (order f validation orr) [b, a] = some a :=
  ⟨sample, { sample with handle := 2 }, by decide, rfl, rfl, by
    intro f validation orr; cases f <;> cases validation <;> cases orr <;> decide⟩

/-- The rule rustbgpd does not implement: MED compared only between routes from
one neighboring AS. -/
def sameAsMedCmp (neighborAs : Route → Nat) : List Step → Route → Route → Ordering
  | [], _, _ => .eq
  | s :: ss, a, b =>
    (if s = .med ∧ neighborAs a ≠ neighborAs b then .eq
      else compare (a.key s) (b.key s)).then (sameAsMedCmp neighborAs ss a b)

/-- Under that rule three routes form a cycle, so no order-independent pairwise
selection exists. Comparing MED between all routes is what makes
`cmp_total_preorder` true. -/
theorem same_as_med_is_cyclic : ∃ (neighborAs : Route → Nat) (a b c : Route),
    let lt x y := sameAsMedCmp neighborAs (order .unicast true false) x y = .lt
    lt a b ∧ lt b c ∧ lt c a :=
  ⟨fun r => if r.handle = 2 then 65002 else 65001,
    { sample with handle := 1, routerId := 1, med := some 10 },
    { sample with handle := 2, routerId := 2, med := some 0 },
    { sample with handle := 3, routerId := 3, med := some 5 }, by decide⟩

end BestPath
