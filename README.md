# route-rules

Auto-updated proxy rule sets for Mihomo / Clash, sing-box, and Surge, built daily and checked with the official rule compilers.

## Use the Rules

Browse the full rule-set list and copy-paste Surge configuration example on the [`rules` branch](https://github.com/dodotop/route-rules/tree/rules).

Live raw URLs (base `https://raw.githubusercontent.com/dodotop/route-rules/rules/`):

| Client | URL Pattern | Notes |
| --- | --- | --- |
| Surge | `surge/<name>.list` | IP rules include `no-resolve` |
| Mihomo / Clash | `mihomo/domain/<name>.mrs`, `mihomo/ipcidr/<name>.mrs` | Readable `.yaml` versions sit alongside `.mrs` |
| sing-box | `sing-box/<name>.srs` | Readable `.json` versions sit alongside `.srs` |

## Features

- Daily automated updates, validated with the official compilers before publishing.
- Both compact binary and human-readable formats side by side.
- Split by region and service so you subscribe only to what you need.

## Build Locally

Requires Go 1.27+.

```sh
make test
make build GFWLIST=/path/to/list.txt
```

## License & Credits

This repository is licensed under the [GNU General Public License v3.0](LICENSE). Upstream rule data comes from:

- [gfwlist](https://github.com/gfwlist/gfwlist) — [LGPL-2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt)
- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) — [GPL-3.0](https://www.gnu.org/licenses/gpl-3.0.txt)
- [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) — MIT
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — MIT
- [Telegram official CIDR list](https://core.telegram.org/resources/cidr.txt) — official IPv4/IPv6 CIDR dataset
