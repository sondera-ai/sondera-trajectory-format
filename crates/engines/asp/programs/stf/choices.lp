% GENERATED from src/vocabulary.rs; do not edit.
% The only choices in a solve: each answer set is one reading of the
% uncertain facts of the record.
1 { link_candidate(X1, X2, X3, X4) : maybe_one(G, link_candidate(X1, X2, X3, X4)) } 1 :- maybe_group(G).
{ tag(X1, X2) } :- maybe(tag(X1, X2)).
{ seed(X1, X2) } :- maybe(seed(X1, X2)).
