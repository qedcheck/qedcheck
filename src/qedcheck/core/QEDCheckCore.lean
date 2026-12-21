import Std

namespace QEDCheckCore

theorem affine_three_point_farkas_upper
    (S x1 y1 x2 y2 x3 y3 eps A B D : Int)
    (hD : 0 < D)
    (h12 : x1 < x2) (h23 : x2 < x3)
    (h_lo1 : -(D * eps) ≤ D * y1 - (A * x1 + B * S))
    (_h_hi1 : D * y1 - (A * x1 + B * S) ≤ D * eps)
    (_h_lo2 : -(D * eps) ≤ D * y2 - (A * x2 + B * S))
    (h_hi2 : D * y2 - (A * x2 + B * S) ≤ D * eps)
    (h_lo3 : -(D * eps) ≤ D * y3 - (A * x3 + B * S))
    (_h_hi3 : D * y3 - (A * x3 + B * S) ≤ D * eps)
    (h_gap : 2 * (x3 - x1) * eps < (x3 - x1) * y2 - (x3 - x2) * y1 - (x2 - x1) * y3) :
    False := by
  have hw1 : 0 ≤ x3 - x2 := by omega
  have hw3 : 0 ≤ x2 - x1 := by omega
  have hw2 : 0 ≤ x3 - x1 := by omega
  have hcancel :
      (x3 - x1) * (D * y2 - (A * x2 + B * S))
      - (x3 - x2) * (D * y1 - (A * x1 + B * S))
      - (x2 - x1) * (D * y3 - (A * x3 + B * S))
      = D * ((x3 - x1) * y2 - (x3 - x2) * y1 - (x2 - x1) * y3) := by
    have c1 : (x3 - x1) * (D * y2) = D * ((x3 - x1) * y2) := Int.mul_left_comm _ _ _
    have c2 : (x3 - x2) * (D * y1) = D * ((x3 - x2) * y1) := Int.mul_left_comm _ _ _
    have c3 : (x2 - x1) * (D * y3) = D * ((x2 - x1) * y3) := Int.mul_left_comm _ _ _
    have eB : (x3 - x1) * (B * S) - (x3 - x2) * (B * S) - (x2 - x1) * (B * S) = 0 := by
      rw [← Int.sub_mul, ← Int.sub_mul]
      have z : (x3 - x1) - (x3 - x2) - (x2 - x1) = 0 := by omega
      rw [z, Int.zero_mul]
    have eA : (x3 - x1) * (A * x2) - (x3 - x2) * (A * x1) - (x2 - x1) * (A * x3) = 0 := by
      have p1 : (x3 - x1) * (A * x2) = A * (x3 * x2 - x1 * x2) := by
        rw [Int.mul_left_comm, Int.sub_mul]
      have p2 : (x3 - x2) * (A * x1) = A * (x3 * x1 - x2 * x1) := by
        rw [Int.mul_left_comm, Int.sub_mul]
      have p3 : (x2 - x1) * (A * x3) = A * (x2 * x3 - x1 * x3) := by
        rw [Int.mul_left_comm, Int.sub_mul]
      rw [p1, p2, p3, ← Int.mul_sub, ← Int.mul_sub]
      have k1 : x3 * x2 = x2 * x3 := Int.mul_comm _ _
      have k2 : x3 * x1 = x1 * x3 := Int.mul_comm _ _
      have k3 : x2 * x1 = x1 * x2 := Int.mul_comm _ _
      rw [k1, k2, k3]
      have z : (x2 * x3 - x1 * x2) - (x1 * x3 - x1 * x2) - (x2 * x3 - x1 * x3) = 0 := by omega
      rw [z, Int.mul_zero]
    simp only [Int.mul_sub, Int.mul_add]
    rw [c1, c2, c3]
    omega
  have hupper :
      D * ((x3 - x1) * y2 - (x3 - x2) * y1 - (x2 - x1) * y3)
      ≤ D * (2 * (x3 - x1) * eps) := by
    have n1 : (x3 - x2) * (-(D * eps)) ≤ (x3 - x2) * (D * y1 - (A * x1 + B * S)) :=
      Int.mul_le_mul_of_nonneg_left h_lo1 hw1
    have n3 : (x2 - x1) * (-(D * eps)) ≤ (x2 - x1) * (D * y3 - (A * x3 + B * S)) :=
      Int.mul_le_mul_of_nonneg_left h_lo3 hw3
    have n2 : (x3 - x1) * (D * y2 - (A * x2 + B * S)) ≤ (x3 - x1) * (D * eps) :=
      Int.mul_le_mul_of_nonneg_left h_hi2 hw2
    have hsum :
        (x3 - x1) * (D * eps) - (x3 - x2) * (-(D * eps)) - (x2 - x1) * (-(D * eps))
        = D * (2 * (x3 - x1) * eps) := by
      have q1 : (x3 - x2) * (-(D * eps)) = -((x3 - x2) * (D * eps)) := Int.mul_neg _ _
      have q2 : (x2 - x1) * (-(D * eps)) = -((x2 - x1) * (D * eps)) := Int.mul_neg _ _
      rw [q1, q2]
      have q3 : (x3 - x1) * (D * eps) - -((x3 - x2) * (D * eps)) - -((x2 - x1) * (D * eps))
                = ((x3 - x1) + (x3 - x2) + (x2 - x1)) * (D * eps) := by
        rw [Int.sub_neg, Int.sub_neg, Int.add_mul, Int.add_mul]
      rw [q3]
      have q4 : (x3 - x1) + (x3 - x2) + (x2 - x1) = 2 * (x3 - x1) := by omega
      rw [q4, Int.mul_left_comm, Int.mul_assoc]
    omega
  have hstrict :
      D * (2 * (x3 - x1) * eps) < D * ((x3 - x1) * y2 - (x3 - x2) * y1 - (x2 - x1) * y3) :=
    Int.mul_lt_mul_of_pos_left h_gap hD
  omega


theorem affine_three_point_farkas_lower
    (S x1 y1 x2 y2 x3 y3 eps A B D : Int) (hD : 0 < D)
    (h12 : x1 < x2) (h23 : x2 < x3)
    (h_lo1 : -(D * eps) ≤ D * y1 - (A * x1 + B * S))
    (h_hi1 : D * y1 - (A * x1 + B * S) ≤ D * eps)
    (h_lo2 : -(D * eps) ≤ D * y2 - (A * x2 + B * S))
    (h_hi2 : D * y2 - (A * x2 + B * S) ≤ D * eps)
    (h_lo3 : -(D * eps) ≤ D * y3 - (A * x3 + B * S))
    (h_hi3 : D * y3 - (A * x3 + B * S) ≤ D * eps)
    (h_gap : 2 * (x3 - x1) * eps < (x3 - x2) * y1 + (x2 - x1) * y3 - (x3 - x1) * y2) : False := by
  apply affine_three_point_farkas_upper S x1 (-y1) x2 (-y2) x3 (-y3) eps (-A) (-B) D hD h12 h23
  all_goals (simp only [Int.mul_neg, Int.neg_mul]; omega)

theorem monotone_inversion_impossible (x1 y1 x2 y2 eps : Int)
    (hord : x1 ≤ x2) (hinv : y2 + eps < y1 - eps) :
    ¬ ∃ (f : Int → Int), (∀ u v, u ≤ v → f u ≤ f v) ∧
      -eps ≤ f x1 - y1 ∧ f x1 - y1 ≤ eps ∧ -eps ≤ f x2 - y2 ∧ f x2 - y2 ≤ eps := by
  rintro ⟨f, hmono, h1, h2, h3, h4⟩
  have h := hmono x1 x2 hord
  omega

theorem contiguous_upper_clip_impossible (S v1 x1 y1 v2 x2 y2 eps : Int)
    (hv : v1 < v2) (h1 : eps < y1 - x1 ∨ y1 - x1 < -eps)
    (h2 : eps < y2 - S ∨ y2 - S < -eps) :
    ¬ ∃ (v_cut : Int),
      ((v1 ≥ v_cut → -eps ≤ y1 - S ∧ y1 - S ≤ eps) ∧
       (v1 < v_cut → -eps ≤ y1 - x1 ∧ y1 - x1 ≤ eps)) ∧
      ((v2 ≥ v_cut → -eps ≤ y2 - S ∧ y2 - S ≤ eps) ∧
       (v2 < v_cut → -eps ≤ y2 - x2 ∧ y2 - x2 ≤ eps)) := by
  rintro ⟨v_cut, ⟨_, hlo⟩, ⟨hhi, _⟩⟩
  by_cases h : v_cut ≤ v2
  · have hh := hhi h
    omega
  · have hh := hlo (by omega)
    omega

theorem duplicate_vectors_not_pairwise_distinct (vA vB : List Int) (heq : vA = vB) :
    ∀ (prefixCols restCols : List (List Int)), ¬ List.Pairwise (· ≠ ·) (prefixCols ++ vA :: vB :: restCols) := by
  intro prefixCols
  induction prefixCols with
  | nil =>
    intro restCols hp
    exact (List.pairwise_cons.mp hp).1 vB (by simp) heq
  | cons _col _tail ih =>
    intro restCols hp
    exact ih restCols (List.pairwise_cons.mp hp).2

theorem benign_identity_witness (xs ys : List Int) (heq : xs = ys) :
    ∃ (a b : Int), a = 1 ∧ b = 0 ∧ xs.map (fun x => a * x + b) = ys := by
  exact ⟨1, 0, rfl, rfl, by simpa using heq⟩

theorem all_pairs_closer_to_anchor (S : Int) (pairs : List (Int × Int))
    (h : pairs.all (fun p => decide (Int.natAbs (p.2 - S) < Int.natAbs (p.1 - S))) = true) :
    ∀ p ∈ pairs, Int.natAbs (p.2 - S) < Int.natAbs (p.1 - S) := by
  simpa using (List.all_eq_true.mp h)

theorem bound_gap_impossible (lo hi eps : Int) (hgt : hi + eps < lo - eps) :
    ¬ ∃ (x : Int), lo - eps ≤ x ∧ x ≤ hi + eps := by
  rintro ⟨x, hlo, hhi⟩
  omega

theorem grim_sum_impossible (n meanS scale halfUlp s0 : Int)
    (hs : 0 < scale)
    (hlo : s0 * scale < n * (meanS - halfUlp))
    (hhi : n * (meanS + halfUlp) < (s0 + 1) * scale) :
    ¬ ∃ (s : Int), n * (meanS - halfUlp) ≤ s * scale ∧ s * scale ≤ n * (meanS + halfUlp) := by
  rintro ⟨s, h1, h2⟩
  by_cases hle : s ≤ s0
  · have hm : s * scale ≤ s0 * scale := Int.mul_le_mul_of_nonneg_right hle (by omega)
    omega
  · have hge : s0 + 1 ≤ s := by omega
    have hm : (s0 + 1) * scale ≤ s * scale := Int.mul_le_mul_of_nonneg_right hge (by omega)
    omega

theorem weighted_sum_gap_impossible (coeffs vals : List Int) (target eps : Int)
    (hgap : eps < (List.zipWith (· * ·) coeffs vals).sum - target ∨
            (List.zipWith (· * ·) coeffs vals).sum - target < -eps) :
    ¬ (-eps ≤ (List.zipWith (· * ·) coeffs vals).sum - target ∧
       (List.zipWith (· * ·) coeffs vals).sum - target ≤ eps) := by
  rintro ⟨h1, h2⟩
  rcases hgap with h | h <;> omega

end QEDCheckCore
