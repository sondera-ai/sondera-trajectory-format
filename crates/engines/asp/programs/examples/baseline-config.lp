% Baseline pack parameters for the worked example: the former
% example-policy-set.lp's untrusted channel and allow_flow rules, which the
% baseline pack (packs/baseline/) reads as facts.

% Content from the web lowers integrity.
baseline_taint_untrusted_channel(web).

% Source code may go to the organization's version control; a task adds
% that integrity must be high.
baseline_flow_allow(org, source_code, vcs_org, always).
baseline_flow_allow(task, source_code, vcs_org, high_integrity).

% Mail names its recipient in "to".
baseline_flow_recipient_arg("mcp__mail__send", "to").
