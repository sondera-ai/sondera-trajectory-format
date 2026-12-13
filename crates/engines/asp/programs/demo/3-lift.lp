% Step 3, as a policy module writes it: step 2's rule unchanged, and a lift
% for the same approval. The deny still holds; the verdict sets it aside
% because the lift holds in every answer set, so e7 is lifted.
#include "2-state.lp".
#include "../lib/grants.lp".

event(e6a,t0,6,control,approval). approval(e6a,d7,g3,approve_egress).

lift(E, "exfil", approved(approve_egress)) :- granted(E, approve_egress).

#show lift/3.
