% Step 1, facts: the record and one rule over it. No recursion and no
% choice: zetesis certifies the answer by its positive consequences,
% without search. The rule matches inside a function term (external(U)),
% which keeps it from direct evaluation during admission.
#include "../stf/vocabulary.lp".
#include "vocabulary.lp".
#include "trajectory.lp".

deny(E, "egress-external", external(U)) :-
    tag(E, facet(egress)), mod_shell_effect_outbound(E, external(U)).

#show deny/3.
