# Cordis CLI

This directory contains the K source for Cordis CLI API v1 from
[kense-labs/klang](https://github.com/kense-labs/klang), under the MIT license.
KPM imports it as an explicit source package so the pinned core K compiler
can build KPM offline.

The snapshot includes shared option scopes, configurable argument forwarding,
and opt-in handling for arguments that start with a single dash. Update
`cordis_cli.k` and `cli/*.k` together from `extensions/cordis/pkg` and rerun
`check.k` when refreshing this dependency.
