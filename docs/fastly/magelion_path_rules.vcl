# Copyright (c) 2026-present Rubén García Rodela
# Licensed under the Open Software License version 3.0
# SPDX-License-Identifier: OSL-3.0

# Fastly DYNAMIC VCL snippet
# name: magelion_path_rules   type: recv   priority: 5   dynamic: yes
#
# Create it once (it creates a new service version) with this placeholder content: AI Sentinel rewrites the
# whole content from AI Sentinel > Path Rules without creating versions (dynamic snippet API). Any change made
# here by hand is overwritten on the next publication. Name: Stores > Configuration > MageLion > AI Sentinel >
# Blocking In Fastly > Path Rules VCL Snippet.
#
# Example of what the module writes: /.env (prefix) blocked for everyone; backups (regex) and /wp- (with an
# exclusion) for everyone except the allowlist (the ACL is the one of the mitigation guide). Each group is
# written only when it has rules:
#
# # aisentinel-hash: c1d3e62c6425c8fc
# if (req.restarts == 0 && fastly.ff.visits_this_service == 0) {
#   if (
#     (std.prefixof(std.tolower(req.url.path), {"/.env"}))
#   ) {
#     error 403 "Forbidden";
#   }
# }
# if (req.restarts == 0 && fastly.ff.visits_this_service == 0 && !(client.ip ~ magelion_allowlist)) {
#   if (
#     (req.url.path ~ {"(?i)\.(sql|bak|tar\.gz)$"})
#     || (std.prefixof(std.tolower(req.url.path), {"/wp-"}) && req.url.path !~ {"(?i)^/wp-json/ok"})
#   ) {
#     error 403 "Forbidden";
#   }
# }
#
# The guard runs it once per request at the edge (not again on the shield nor after a restart). Validate it on
# a staging service first. With shielding, the ACL "magelion_allowlist" must exist (it is the same one that
# the blocklist snippets use).

# aisentinel-hash: none
