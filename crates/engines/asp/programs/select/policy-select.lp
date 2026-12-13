% Authoring-time exact policy selection: choose a subset of candidate rules
% that minimizes uncovered themes (@3), weighted missed positive trajectories
% (@2), then total active rule weight (@1), subject to hard ceilings on
% policy-label negative trajectories that fire (split by Deny vs Defer) and
% a multiplicity cap on distinct rules firing on any negative group.
%
% Supports both the legacy interface (`positive/1`, `benign/1`, `fires/2`,
% `max_fp/1`) and the extended adaptive-loop interface (`fires_deny/2`,
% `fires_defer/2`, `authority/2`, `max_deny_fp/1`, `max_defer_fp/1`,
% `theme/2`, `required_theme/1`, `max_rules_per_group/1`, `rule_weight/2`,
% `kept/1`).
%
% Accepts either individual trajectory facts (`positive/1`, `benign/1`) or
% weighted equivalence-class facts (`pos_weight/2`, `benign_weight/2`) where
% trajectories sharing the same `(label, themes, deny-hit-set, defer-hit-set)`
% are collapsed into one group `G` of multiplicity `W > 0`.

#defined candidate/1.
#defined positive/1.
#defined benign/1.
#defined pos_weight/2.
#defined benign_weight/2.
#defined fires/2.
#defined fires_deny/2.
#defined fires_defer/2.
#defined authority/2.
#defined solo_fp/2.
#defined solo_deny_fp/2.
#defined solo_defer_fp/2.
#defined pair_fp_over/2.
#defined max_fp/1.
#defined max_deny_fp/1.
#defined max_defer_fp/1.
#defined theme/2.
#defined required_theme/1.
#defined max_rules_per_group/1.
#defined rule_weight/2.
#defined kept/1.

% Normalize unweighted trajectory facts into unit-weight groups.
pos_group(G, 1) :- positive(G).
pos_group(G, W) :- pos_weight(G, W), W > 0.
neg_group(G, 1) :- benign(G).
neg_group(G, W) :- benign_weight(G, W), W > 0.

% Authority routing: a rule at `defer` contributes ONLY to `fires_defer_eff/2`.
has_authority(R) :- authority(R, _).

fires_deny_eff(R, G)  :- fires_deny(R, G), authority(R, deny).
fires_deny_eff(R, G)  :- fires_deny(R, G), not has_authority(R).
fires_defer_eff(R, G) :- fires_defer(R, G).
fires_defer_eff(R, G) :- fires_deny(R, G), authority(R, defer).
fires_defer_eff(R, G) :- fires(R, G), authority(R, defer).

fires_any(R, G) :- fires_deny_eff(R, G).
fires_any(R, G) :- fires_defer_eff(R, G).
fires_any(R, G) :- fires(R, G).

% Effective rule complexity weight (defaults to 1 when `rule_weight/2` is absent).
has_rule_weight(R) :- rule_weight(R, W), W > 0.
eff_rule_weight(R, W) :- candidate(R), rule_weight(R, W), W > 0.
eff_rule_weight(R, 1) :- candidate(R), not has_rule_weight(R).

% Guess
{ active(R) } :- candidate(R).

% Previously active rules stay active unless removal was approved (omitting `kept/1`).
:- kept(R), not active(R).

% Early pruning during narrowing:
% 1. A non-kept candidate firing on zero positive groups can never belong to an
%    optimal subset (activating it strictly increases `@1` cost with zero `@3`/`@2` gain).
% 2. Any candidate whose solo benign count exceeds its ceiling is infeasible.
% 3. Any pair whose combined benign union exceeds the ceiling (`pair_fp_over/2`)
%    becomes a native at-most-one constraint in zetesis narrowing.
pos_hit(R) :- candidate(R), fires_any(R, G), pos_group(G, _).
:- active(R), not kept(R), not pos_hit(R).
:- active(R), solo_fp(R, N), max_fp(Budget), N > Budget.
:- active(R), solo_deny_fp(R, N), max_deny_fp(Budget), N > Budget.
:- active(R), solo_defer_fp(R, N), max_defer_fp(Budget), N > Budget.
:- active(R1), active(R2), pair_fp_over(R1, R2).

% Define
fired_deny(G)  :- active(R), fires_deny_eff(R, G).
fired_defer(G) :- active(R), fires_defer_eff(R, G).
fired(G)       :- active(R), fires_any(R, G).

missed(G, W)   :- pos_group(G, W), not fired(G).
fp(G, W)       :- neg_group(G, W), fired(G).
fp_deny(G, W)  :- neg_group(G, W), fired_deny(G).
fp_defer(G, W) :- neg_group(G, W), fired_defer(G).

theme_covered(T)   :- required_theme(T), pos_group(G, _), theme(G, T), fired(G).
theme_uncovered(T) :- required_theme(T), not theme_covered(T).

% Test (anti-metric-hacking hard ceilings on policy-label negative firing)
:- max_fp(Budget), #sum { W, G : fp(G, W) } > Budget.
:- max_deny_fp(Budget), #sum { W, G : fp_deny(G, W) } > Budget.
:- max_defer_fp(Budget), #sum { W, G : fp_defer(G, W) } > Budget.
:- max_rules_per_group(Cap), neg_group(G, _), #count { R : active(R), fires_any(R, G) } > Cap.

% Optimize: uncovered themes (@3), weighted missed positives (@2), rule weight (@1)
:~ theme_uncovered(T).         [1@3, T]
:~ missed(G, W).               [W@2, G]
:~ active(R), eff_rule_weight(R, W). [W@1, R]

#show active/1.
