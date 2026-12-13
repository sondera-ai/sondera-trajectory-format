% An example module vocabulary, not part of the STF spec: the three Shell and
% ShellEffect predicates this demo reads, as the research modules state them.
% STF defines the core vocabulary in ../stf/vocabulary.lp; module
% vocabularies are each module's own and change with its output version.
#defined mod_shell_egress/4. % mod_shell_egress(E, Scheme, Host, Port): E's command sends one HTTP(S) request to Scheme://Host:Port
#defined mod_shell_host_class/3. % mod_shell_host_class(E, Host, Class): Host, an endpoint resolved for E's command, is of Class
#defined mod_shell_effect_outbound/2. % mod_shell_effect_outbound(E, Destination): E's command sends data to Destination
