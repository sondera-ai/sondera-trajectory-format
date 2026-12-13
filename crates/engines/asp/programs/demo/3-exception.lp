% Step 3, exception: deny unless an approval covers the upload. A person
% approved e7's request (e6a); lib/grants derives granted/2 from it, and
% default negation keeps the deny from being derived at all.
#include "exfil.lp".
#include "../lib/grants.lp".

event(e6a,t0,6,control,approval). approval(e6a,d7,g3,approve_egress).

deny(E, "exfil", trifecta) :- exfil(E), not granted(E, approve_egress).

#show deny/3.
