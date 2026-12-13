% Step 2, state: the lethal trifecta (exfil.lp). lib/fluents is recursive,
% so the answer is certified by stratified evaluation, still without search.
#include "exfil.lp".

deny(E, "exfil", trifecta) :- exfil(E).

#show deny/3.
