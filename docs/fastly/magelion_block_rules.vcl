# Copyright (c) 2026-present Rubén García Rodela
# Licensed under the Open Software License version 3.0
# SPDX-License-Identifier: OSL-3.0

# Fastly Custom VCL snippet
# name: magelion_block_rules   type: recv   priority: 4
#
# Blocks the requests matching the rules of the dynamic Edge Dictionary "magelion_block_rules", where AI
# Sentinel writes its rule blocks (no new service version). Keys:
#   uatoken:<bot>   bot name in the user agent, any version and address (e.g. uatoken:gptbot)
#   ua:<ua>         exact lowercase user agent ("ua:" alone = no user agent)
#   ja3:<md5>       TLS JA3 fingerprint
#   ja4:<value>     TLS JA4 fingerprint
#   path:<path>     exact path, without query string (case-sensitive)
# The bot name is the first product token of the user agent ("examplebot/1.1 (...)" -> examplebot) or the one
# after "compatible;" ("Mozilla/5.0 (compatible; ExampleBot/1.1; ...)" -> examplebot). The module computes it
# the same way (Model/Mitigation/BlockRule::tokensOf()).
#
# Requires the dictionary "magelion_block_rules" and the ACL "magelion_allowlist" (see docs/INSTALLATION.md).
# Allowlisted addresses are never blocked. Validate it on a staging service first: check that the service
# compiles with tls.client.ja4 (otherwise remove that line and do not use "ja4:" rules) and, if Fastly
# requires local declarations at the start of the subroutine, move the "declare local" lines out of the if.

if (req.restarts == 0 && fastly.ff.visits_this_service == 0 && !(client.ip ~ magelion_allowlist)) {
  declare local var.magelion_ua STRING;
  declare local var.magelion_token STRING;
  declare local var.magelion_compat STRING;
  set var.magelion_ua = std.tolower(req.http.User-Agent);
  set var.magelion_token = regsub(var.magelion_ua, "^([^/ ;()]+).*$", "\1");
  set var.magelion_compat = regsub(var.magelion_ua, "^.*compatible; ?([^/;)]+).*$", "\1");

  if (table.contains(magelion_block_rules, "ua:" + var.magelion_ua)
      || (!req.http.User-Agent && table.contains(magelion_block_rules, "ua:"))
      || table.contains(magelion_block_rules, "uatoken:" + var.magelion_token)
      || (var.magelion_compat != var.magelion_ua && table.contains(magelion_block_rules, "uatoken:" + var.magelion_compat))
      || table.contains(magelion_block_rules, "ja3:" + tls.client.ja3_md5)
      || table.contains(magelion_block_rules, "ja4:" + tls.client.ja4)
      || table.contains(magelion_block_rules, "path:" + req.url.path)) {
    error 403 "Forbidden";
  }
}
