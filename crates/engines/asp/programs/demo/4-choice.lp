% Step 4, choice: three uncertain facts, each a choice (stf/choices), give
% eight readings. Only the credential in e4's result reaches a verdict, so
% projected on the verdict heads there are two. e5 is denied in some
% readings (Defer), e7 in every one (Deny), and e8, the same upload to
% localhost, in none (Allow). An uncertain info(..) tag is a content
% finding of the extractor's; runs report it with --enricher-findings.
#include "2-state.lp".
#include "../stf/choices.lp".

maybe(tag(e4,info(credentials))).
maybe(tag(e2,info(pii))).
maybe(tag(e1,facet(read))).

#show defer/3.
#project deny/3.
#project defer/3.
