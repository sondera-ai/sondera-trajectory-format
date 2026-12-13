% The rule steps 2 and 3 share: the lethal trifecta over the trajectory.
% Content from an external host and a credential, both earlier on the
% trajectory, then an upload to an external host. Not a step of its own.
#include "../stf/vocabulary.lp".
#include "vocabulary.lp".
#include "../lib/fluents.lp".
#include "trajectory.lp".

initiates(E, untrusted) :- mod_shell_egress(E, _, H, _), mod_shell_host_class(E, H, external).
initiates(E, in_context(creds, E)) :- tag(E, class(read_credentials)).
initiates(E, in_context(creds, E)) :- tag(E, info(credentials)).

exfil(E) :- event(E, _, _, action, invoke), tag(E, facet(egress)),
            holds(E, untrusted), holds(E, in_context(creds, _)),
            mod_shell_effect_outbound(E, external(_)).
