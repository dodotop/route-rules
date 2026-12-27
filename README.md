# route-rules (compiled rule-sets)

Compiled artifacts published daily from [dodotop/route-rules (`main`)](https://github.com/dodotop/route-rules/tree/main).

## Client Config Examples

| Client | View | Raw URL |
| --- | --- | --- |
| Surge | [`examples/surge.conf`](https://github.com/dodotop/route-rules/blob/rules/examples/surge.conf) | `https://raw.githubusercontent.com/dodotop/route-rules/rules/examples/surge.conf` |
| Mihomo / Clash | [`examples/mihomo.yaml`](https://github.com/dodotop/route-rules/blob/rules/examples/mihomo.yaml) | `https://raw.githubusercontent.com/dodotop/route-rules/rules/examples/mihomo.yaml` |
| sing-box | [`examples/sing-box.json`](https://github.com/dodotop/route-rules/blob/rules/examples/sing-box.json) | `https://raw.githubusercontent.com/dodotop/route-rules/rules/examples/sing-box.json` |

Examples are illustrative routing snippets only: atomic views appear before composed bundles, with no built-in `LAN`, `GEOIP`, or `GEOSITE` rules.

## Raw URL Patterns

- Surge: `https://raw.githubusercontent.com/dodotop/route-rules/rules/surge/<view>.list`
- Mihomo: `https://raw.githubusercontent.com/dodotop/route-rules/rules/mihomo/domain/<view>.mrs` (and `mihomo/ipcidr/<view>.mrs` only for views with IP rules)
- sing-box: `https://raw.githubusercontent.com/dodotop/route-rules/rules/sing-box/<view>.srs`

Readable source companions sit alongside binaries at `mihomo/{domain,ipcidr}/<view>.yaml` and `sing-box/<view>.json`.

## License & Credits

Project code is licensed under [GNU GPL-3.0](https://github.com/dodotop/route-rules/blob/main/LICENSE). Upstream rule data comes from:

- [gfwlist](https://github.com/gfwlist/gfwlist) — [LGPL-2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt)
- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) — [GPL-3.0](https://www.gnu.org/licenses/gpl-3.0.txt)
- [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) — MIT
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — MIT
- [Telegram official CIDR list](https://core.telegram.org/resources/cidr.txt) — official IPv4/IPv6 CIDR dataset
