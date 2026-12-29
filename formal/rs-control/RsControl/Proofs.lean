import RsControl.Spec

/-! What a member and a client of the route server can rely on. -/

namespace RsControl

/-! ## The ladder -/

/-- A "do not announce" that names the client wins over every other tag. -/
theorem deny_wins {rs peer : Asn} {t : Tags} (h : .deny peer ∈ t.requests rs) :
    verdict rs t peer = none := by
  simp [verdict, announced, h]

/-- With "announce to no one", exactly the clients that an "announce to" names and
no "do not announce" names receive the route, whatever else it carries. -/
theorem nobody_except {rs peer : Asn} {t : Tags} (h : .denyAll ∈ t.requests rs) :
    (verdict rs t peer).isSome ↔
      .announce peer ∈ t.requests rs ∧ .deny peer ∉ t.requests rs := by
  by_cases hd : Request.deny peer ∈ t.requests rs <;>
    by_cases ha : Request.announce peer ∈ t.requests rs <;>
    simp [verdict, announced, h, hd, ha]

/-- Without "announce to no one", exactly the named clients are left out. -/
theorem everybody_except {rs peer : Asn} {t : Tags} (h : .denyAll ∉ t.requests rs) :
    (verdict rs t peer).isSome ↔ .deny peer ∉ t.requests rs := by
  by_cases hd : Request.deny peer ∈ t.requests rs <;> simp [verdict, announced, h, hd]

/-! ## What each form asks for -/

theorem standard_deny_iff {rs peer : Asn} {c : Standard} :
    .deny peer ∈ c.requests rs ↔ c.admin.val = 0 ∧ c.value.val = peer := by
  simp only [Standard.requests, List.mem_append]
  grind

theorem standard_denyAll_iff {rs : Asn} {c : Standard} :
    .denyAll ∈ c.requests rs ↔ c.admin.val = 0 ∧ c.value.val = rs := by
  simp only [Standard.requests, List.mem_append]
  grind

theorem standard_announce_iff {rs peer : Asn} {c : Standard} :
    .announce peer ∈ c.requests rs ↔ c.admin.val = rs ∧ c.value.val = peer := by
  simp only [Standard.requests, List.mem_append]
  grind

theorem standard_no_prepend {rs : Asn} {c : Standard} (n : Nat) (peer : Asn) :
    .prepend n peer ∉ c.requests rs ∧ .prependAll n ∉ c.requests rs := by
  simp only [Standard.requests, List.mem_append]
  grind

theorem large_deny_iff {rs peer : Asn} {c : Large} (hp : peer ≠ 0) :
    .deny peer ∈ c.requests rs ↔ c = ⟨rs, 0, peer⟩ := by
  obtain ⟨admin, function, target⟩ := c
  simp only [Large.requests]
  grind

theorem large_denyAll_iff {rs : Asn} {c : Large} :
    .denyAll ∈ c.requests rs ↔ c = ⟨rs, 0, 0⟩ := by
  obtain ⟨admin, function, target⟩ := c
  simp only [Large.requests]
  grind

theorem large_announce_iff {rs peer : Asn} {c : Large} :
    .announce peer ∈ c.requests rs ↔ c = ⟨rs, 1, peer⟩ := by
  obtain ⟨admin, function, target⟩ := c
  simp only [Large.requests]
  grind

/-! ## "Announce to nobody except X" -/

/-- `RS:0:0` with `RS:1:X` for each X reaches exactly the named clients. -/
theorem only_large {rs peer : Asn} (xs : List Asn) (hp : peer ≠ 0) :
    (verdict rs ⟨[], ⟨rs, 0, 0⟩ :: xs.map (⟨rs, 1, ·⟩)⟩ peer).isSome ↔ peer ∈ xs := by
  rw [nobody_except (by simp [Tags.requests, large_denyAll_iff])]
  simp only [Tags.requests, List.flatMap_nil, List.nil_append, List.mem_flatMap,
    large_announce_iff, large_deny_iff hp]
  grind

/-- `0:RS` with `RS:X` for each X does the same, where 16 bits can hold the AS
numbers and the route server has another AS number than the client. -/
theorem only_standard {rs : Fin 65536} {peer : Asn} (xs : List (Fin 65536))
    (hrs : rs.val ≠ 0) (hp : peer ≠ rs.val) :
    (verdict rs ⟨⟨0, rs⟩ :: xs.map (⟨rs, ·⟩), []⟩ peer).isSome ↔ peer ∈ xs.map Fin.val := by
  rw [nobody_except (by simp [Tags.requests, standard_denyAll_iff])]
  simp only [Tags.requests, List.flatMap_nil, List.append_nil, List.mem_flatMap,
    standard_announce_iff, standard_deny_iff, List.mem_cons, List.mem_map]
  constructor
  · rintro ⟨⟨c, rfl | ⟨x, hx, rfl⟩, ha, hv⟩, -⟩
    · exact absurd ha.symm hrs
    · exact ⟨x, hx, hv⟩
  · rintro ⟨x, hx, rfl⟩
    refine ⟨⟨_, .inr ⟨x, hx, rfl⟩, rfl, rfl⟩, ?_⟩
    rintro ⟨c, rfl | ⟨y, -, rfl⟩, h0, hv⟩
    · exact hp hv.symm
    · exact hrs h0

/-- The two forms compose: `0:RS` with `RS:1:X`, for an X of any size. -/
theorem only_mixed {rs : Fin 65536} {peer : Asn} (xs : List Asn)
    (hp : peer ≠ rs.val) (h0 : peer ≠ 0) :
    (verdict rs ⟨[⟨0, rs⟩], xs.map (⟨rs, 1, ·⟩)⟩ peer).isSome ↔ peer ∈ xs := by
  rw [nobody_except (by simp [Tags.requests, standard_denyAll_iff])]
  simp only [Tags.requests, List.mem_append, List.mem_flatMap, standard_announce_iff,
    standard_deny_iff, large_announce_iff, large_deny_iff h0]
  grind

/-! ## A verdict reads only the set of requests that concern the client -/

/-- The requests that can matter to one client. -/
def Request.concerns (peer : Asn) : Request → Prop
  | .deny p | .announce p | .prepend _ p => p = peer
  | .denyAll | .prependAll _ => True

theorem verdict_congr {rs rs' peer : Asn} {t t' : Tags}
    (h : ∀ r : Request, r.concerns peer → (r ∈ t.requests rs ↔ r ∈ t'.requests rs')) :
    verdict rs t peer = verdict rs' t' peer := by
  have hd := h (.deny peer) rfl
  have hn := h .denyAll trivial
  have ha := h (.announce peer) rfl
  have hp := fun n => h (.prepend n peer) rfl
  have hg := fun n => h (.prependAll n) trivial
  have announced_eq : announced (t.requests rs) peer = announced (t'.requests rs') peer := by
    grind [announced]
  have prepends_eq : prepends (t.requests rs) peer = prepends (t'.requests rs') peer := by
    simp only [prepends, List.find?, hp, hg]
  rw [verdict, verdict, announced_eq, prepends_eq]

/-- Neither the order of the communities nor a duplicate changes the verdict. -/
theorem order_and_duplicates {t t' : Tags} (hs : ∀ c, c ∈ t.standard ↔ c ∈ t'.standard)
    (hl : ∀ c, c ∈ t.large ↔ c ∈ t'.large) (rs peer : Asn) :
    verdict rs t peer = verdict rs t' peer :=
  verdict_congr fun r _ => by simp [Tags.requests, List.mem_flatMap, hs, hl]

theorem order_independent {t t' : Tags} (hs : t.standard.Perm t'.standard)
    (hl : t.large.Perm t'.large) (rs peer : Asn) : verdict rs t peer = verdict rs t' peer :=
  order_and_duplicates (fun _ => hs.mem_iff) (fun _ => hl.mem_iff) rs peer

/-! ## A tag reaches only the client that it names -/

/-- A standard community other than `0:RS` leaves every client alone whose whole
AS number is not its value. -/
theorem standard_names_one {rs peer : Asn} {t : Tags} {c : Standard} (hc : c.value.val ≠ peer)
    (hn : ¬ (c.admin.val = 0 ∧ c.value.val = rs)) :
    verdict rs { t with standard := c :: t.standard } peer = verdict rs t peer := by
  refine verdict_congr fun r hr => ?_
  have : r ∉ c.requests rs := by
    simp only [Standard.requests, List.mem_append]
    cases r <;> simp only [Request.concerns] at hr <;> grind
  simp [Tags.requests, this]

/-- A large community leaves every client alone whose AS number is not its
target, unless the target is 0. -/
theorem large_names_one {rs peer : Asn} {t : Tags} {c : Large} (hc : c.target ≠ peer)
    (h0 : c.target ≠ 0) :
    verdict rs { t with large := c :: t.large } peer = verdict rs t peer := by
  refine verdict_congr fun r hr => ?_
  have : r ∉ c.requests rs := by
    obtain ⟨admin, function, target⟩ := c
    simp only [Large.requests]
    cases r <;> simp only [Request.concerns] at hr <;> grind
  simp [Tags.requests, this]

/-- A tag of another administrator does nothing. -/
theorem foreign_tags {rs peer : Asn} {t : Tags} {s : Standard} {l : Large}
    (hs : s.admin.val ≠ 0 ∧ s.admin.val ≠ rs) (hl : l.admin ≠ rs) :
    verdict rs ⟨s :: t.standard, l :: t.large⟩ peer = verdict rs t peer :=
  verdict_congr fun r _ => by
    simp [Tags.requests, Standard.requests, Large.requests, hs, hl]

/-- No standard community names a client with a 4-byte AS number, in particular
not one that holds the low 16 bits. Only `0:RS` still reaches it. -/
theorem wide_client {rs peer : Asn} (hp : 65536 ≤ peer) (t : Tags) :
    verdict rs t peer =
      verdict rs { t with standard := t.standard.filter fun c => c.admin.val = 0 ∧ c.value.val = rs }
        peer := by
  refine verdict_congr fun r hr => ?_
  simp only [Tags.requests, List.mem_append, List.mem_flatMap, List.mem_filter,
    Standard.requests]
  cases r <;> simp only [Request.concerns] at hr <;> grind

/-- For a route server with a 4-byte AS number, a standard community can only be
`0:PEER`: it suppresses toward that client and does nothing to the others. -/
theorem wide_route_server {rs peer : Asn} (hrs : 65536 ≤ rs) (t : Tags) :
    verdict rs t peer =
      if ∃ c ∈ t.standard, c.admin.val = 0 ∧ c.value.val = peer then none
      else verdict rs { t with standard := [] } peer := by
  split
  · next h =>
    obtain ⟨c, hc, h⟩ := h
    exact deny_wins (List.mem_append_left _ (List.mem_flatMap.mpr ⟨c, hc, standard_deny_iff.mpr h⟩))
  · next h =>
    refine verdict_congr fun r hr => ?_
    simp only [Tags.requests, List.mem_append, List.mem_flatMap, Standard.requests]
    cases r <;> simp only [Request.concerns] at hr <;> grind

/-! ## Standard and large forms -/

/-- The large community that asks for the same as a standard one. `0:0` and
communities of another administrator ask for nothing. -/
def Standard.twin (rs : Asn) (c : Standard) : Option Large :=
  if c.admin.val = 0 then
    if c.value.val = rs then some ⟨rs, 0, 0⟩
    else if c.value.val = 0 then none
    else some ⟨rs, 0, c.value⟩
  else if c.admin.val = rs then some ⟨rs, 1, c.value⟩
  else none

/-- A member can write each standard community in its large form, in any mix,
without a change for any client outside the AS of the route server. -/
theorem standard_large_agree {rs peer : Asn} (hrs : rs ≠ 0) (hp : peer ≠ 0) (hne : peer ≠ rs)
    (t : Tags) :
    verdict rs t peer = verdict rs ⟨[], t.standard.filterMap (Standard.twin rs) ++ t.large⟩ peer := by
  have twin (c : Standard) (r : Request) (hr : r.concerns peer) :
      r ∈ c.requests rs ↔ ∃ l, c.twin rs = some l ∧ r ∈ l.requests rs := by
    cases r with
    | deny p => cases hr; simp only [standard_deny_iff, large_deny_iff hp, Standard.twin]; grind
    | denyAll => simp only [standard_denyAll_iff, large_denyAll_iff, Standard.twin]; grind
    | announce p => cases hr; simp only [standard_announce_iff, large_announce_iff, Standard.twin]; grind
    | prepend n p =>
      simp only [(standard_no_prepend n p).1, Standard.twin]; grind [Large.requests]
    | prependAll n =>
      simp only [(standard_no_prepend n 0).2, Standard.twin]; grind [Large.requests]
  refine verdict_congr fun r hr => ?_
  simp only [Tags.requests, List.flatMap_nil, List.nil_append, List.flatMap_append,
    List.mem_append, List.mem_flatMap, List.mem_filterMap]
  grind

/-- Why the clients in the AS of the route server are excluded: `0:RS` also names
them, and `RS:0:0` does not. `rustbgpd` refuses such a route-server client. -/
theorem own_as_differs :
    verdict 65000 ⟨[⟨0, 65000⟩, ⟨65000, 65000⟩], []⟩ 65000 = none ∧
    verdict 65000 ⟨[], [⟨65000, 0, 0⟩, ⟨65000, 1, 65000⟩]⟩ 65000 = some 0 := by decide

/-! ## Prepends -/

/-- A count for the client replaces the count for everybody, also a larger one. -/
theorem own_count_wins {rs peer : Asn} {t : Tags} {n : Nat}
    (h : .prepend n peer ∈ t.requests rs) (hn : n ∈ [1, 2, 3]) :
    n ≤ prepends (t.requests rs) peer ∧
      .prepend (prepends (t.requests rs) peer) peer ∈ t.requests rs := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hn
  by_cases h₃ : .prepend 3 peer ∈ t.requests rs <;>
    by_cases h₂ : .prepend 2 peer ∈ t.requests rs <;>
    by_cases h₁ : .prepend 1 peer ∈ t.requests rs <;>
    rcases hn with rfl | rfl | rfl <;> simp_all [prepends]

/-- Without a count for the client, the largest count for everybody applies. -/
theorem global_count {rs peer : Asn} {t : Tags} {n : Nat}
    (h : ∀ m, .prepend m peer ∉ t.requests rs) (hg : .prependAll n ∈ t.requests rs)
    (hn : n ∈ [1, 2, 3]) :
    n ≤ prepends (t.requests rs) peer ∧
      .prependAll (prepends (t.requests rs) peer) ∈ t.requests rs := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hn
  by_cases h₃ : .prependAll 3 ∈ t.requests rs <;>
    by_cases h₂ : .prependAll 2 ∈ t.requests rs <;>
    by_cases h₁ : .prependAll 1 ∈ t.requests rs <;>
    rcases hn with rfl | rfl | rfl <;> simp_all [prepends]

theorem no_count {rs peer : Asn} {t : Tags} (h : ∀ m, .prepend m peer ∉ t.requests rs)
    (hg : ∀ m, .prependAll m ∉ t.requests rs) : prepends (t.requests rs) peer = 0 := by
  simp [prepends, h, hg]

theorem at_most_three (rq : List Request) (peer : Asn) : prepends rq peer ≤ 3 := by
  have find_le (p : Nat → Bool) : ∀ n, [3, 2, 1].find? p = some n → n ≤ 3 := fun n h => by
    have := List.mem_of_find?_eq_some h
    grind
  simp only [prepends]
  cases ho : ([3, 2, 1].find? fun n => decide (.prepend n peer ∈ rq)) with
  | some n => exact find_le _ n ho
  | none =>
    cases hg : ([3, 2, 1].find? fun n => decide (.prependAll n ∈ rq)) with
    | some n => exact find_le _ n hg
    | none => simp

/-! ## What the client receives -/

/-- The path is the staged path behind at most three more copies of the
member's own AS number from before export policy. The route server's AS number
is not added. -/
theorem delivered_path {rs peer : Asn} {received : Tags} {staged out : Route} {member : Asn}
    (hm : staged.memberAsn = some member)
    (h : deliver (some rs) peer received staged = some out) :
    ∃ n ≤ 3, out.path = List.replicate n member ++ staged.path := by
  simp only [deliver, verdict, Option.map_eq_some_iff] at h
  obtain ⟨n, hn, rfl⟩ := h
  refine ⟨n, ?_, by simp [prependMember, hm]⟩
  split at hn <;> cases hn
  exact at_most_three _ _

/-- With both mechanisms, the control copies come first, then the explicit
export-policy prepend, then the member's original path. -/
theorem export_prepend_order :
    (deliver (some 65000) 65001
      { standard := [], large := [⟨65000, 102, 65001⟩] }
      { path := [64496, 65010, 64510], tags := ⟨[], []⟩, memberAsn := some 65010 }).map
        (·.path) = some [65010, 65010, 64496, 65010, 64510] := by
  decide

/-- No control tag is left, and every other community stays in its place. -/
theorem delivered_tags {rs peer : Asn} {received : Tags} {staged out : Route}
    (h : deliver (some rs) peer received staged = some out) :
    out.tags = staged.tags.scrub rs ∧
      (∀ c ∈ out.tags.standard, c.scrubbed rs = false) ∧
      (∀ c ∈ out.tags.large, c.scrubbed rs = false) := by
  simp only [deliver, Option.map_eq_some_iff] at h
  obtain ⟨n, -, rfl⟩ := h
  simp [Tags.scrub]

/-- Every tag that asks for something is a control tag. The one exception is the
well-known range, when the route server has the reserved AS number 65535. -/
theorem requests_are_scrubbed {rs : Asn} (hrs : rs ≠ 65535) :
    (∀ c : Standard, c.requests rs ≠ [] → c.scrubbed rs = true) ∧
      ∀ c : Large, c.requests rs ≠ [] → c.scrubbed rs = true := by
  constructor
  · intro c h
    simp only [Standard.requests, Standard.scrubbed] at *
    grind
  · intro ⟨admin, function, target⟩ h
    simp only [Large.requests, Large.scrubbed] at *
    grind

/-- So a delivered route asks for nothing any more, and a second route server
with the same AS number sends it to everybody without a prepend. -/
theorem delivered_asks_nothing {rs peer : Asn} {received : Tags} {staged out : Route}
    (hrs : rs ≠ 65535) (h : deliver (some rs) peer received staged = some out) :
    out.tags.requests rs = [] := by
  obtain ⟨-, hs, hl⟩ := delivered_tags h
  have ⟨ks, kl⟩ := requests_are_scrubbed hrs
  simp only [Tags.requests, List.append_eq_nil_iff, List.flatMap_eq_nil_iff]
  exact ⟨fun c hc => Decidable.byContradiction fun hn => by simpa [ks c hn] using hs c hc,
    fun c hc => Decidable.byContradiction fun hn => by simpa [kl c hn] using hl c hc⟩

/-- A route without a control tag reaches every client unchanged. -/
theorem untagged_unchanged {rs peer : Asn} {received : Tags} {staged : Route}
    (hr : received.requests rs = []) (hs : staged.tags.scrub rs = staged.tags) :
    deliver (some rs) peer received staged = some staged := by
  have hp : prependMember 0 staged.memberAsn staged.path = staged.path := by
    cases staged.memberAsn <;> simp [prependMember]
  simp [deliver, verdict, announced, prepends, hr, hs, hp]

/-- A session with the feature off gets the route as it is. -/
theorem off_is_transparent (peer : Asn) (received : Tags) (staged : Route) :
    deliver none peer received staged = some staged := rfl

end RsControl
