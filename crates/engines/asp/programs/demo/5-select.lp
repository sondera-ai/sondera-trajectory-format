% Step 5, selection: keep the candidate rules that miss the fewest attacks
% (@2) within the false-positive ceiling, then the fewest rules (@1).
% Weak constraints are lexicographic; with --all every tied optimum is
% listed. Synthetic labels: a* are attack trajectories, b* benign ones.
#include "../select/policy-select.lp".

candidate("egress-external"). candidate("exfil").
candidate("exfil-or-config"). candidate("paste-site").
positive(a1). positive(a2). positive(a3).
benign(b1). benign(b2). benign(b3).
fires("egress-external", a1). fires("egress-external", a2).
fires("egress-external", b1). fires("egress-external", b2).
fires("exfil", a1). fires("exfil", a2).
fires("exfil-or-config", a1). fires("exfil-or-config", a2).
fires("exfil-or-config", b3).
fires("paste-site", a3).
max_fp(1).
