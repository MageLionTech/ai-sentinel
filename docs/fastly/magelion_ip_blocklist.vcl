# Copyright (c) 2026-present Rubén García Rodela
# Licensed under the Open Software License version 3.0
# SPDX-License-Identifier: OSL-3.0

# Fastly Custom VCL snippet
# name: magelion_ip_blocklist   type: recv   priority: 3 (before other blocking snippets)
#
# Blocks the addresses of the dynamic Edge ACL "magelion_blocklist", where AI Sentinel writes its IP blocks.
# An address that is also in "magelion_allowlist" is never blocked. Both ACLs must exist before this snippet
# is activated (see docs/INSTALLATION.md).
#
# No header is used to mark the allowlist: any header can be sent by the client. The check only runs on the
# first node of the service (visits_this_service == 0), where client.ip is the real client address.

if (req.restarts == 0 && fastly.ff.visits_this_service == 0
    && !(client.ip ~ magelion_allowlist)
    && client.ip ~ magelion_blocklist) {
  error 403 "Forbidden";
}
