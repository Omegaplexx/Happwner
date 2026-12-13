# Conversion limitations

These notes apply to Happwner and hpwnr. A conversion can keep, change, omit or reject an item; check the conversion log for details.

## Xray to sing-box and Mihomo

Both converters support the main Xray proxy protocols: VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, WireGuard, Hysteria, Hysteria2 and TUIC. Support depends on the protocol's settings and the target core.

- Unsupported protocols and transports are skipped. Common examples include XHTTP and mKCP in sing-box; mKCP except VMess in Mihomo; XDRIVE, MASQUE, VLite and MTProto. sing-box has no general Xray `finalmask` support; some masks are recognized for Hysteria settings.
- Proxy types without a matching transport implementation may be skipped rather than emitted as a bare proxy. This includes SOCKS/HTTP under transports and Shadowsocks under transports other than WebSocket with `v2ray-plugin`.
- Nodes with unusable addresses, ports, credentials or keys are skipped. Invalid WireGuard peers may be dropped while usable peers remain. A node that would make the target reject the whole config is removed with a diagnostic.
- Some Xray settings have no equivalent and are omitted. Examples include mux, parts of `sockopt`, DNS fallback/query controls, `targetStrategy`, and some TLS, sniffing and routing options. Where possible the converter reports the loss.
- VMess legacy `alterId` is normalized to zero. Unsupported VMess security values may be normalized to `auto`; VLESS Vision and REALITY are kept only on compatible transports. Check the log for adjustments and dropped nodes.
- Routing and DNS are not identical between cores and Xray. sing-box uses a default DNS server where Xray may fall back between servers; Mihomo has its own DNS behavior. Conflicting routing rules from multiple configs cannot all be preserved; the first conflicting rule wins. Some balancer strategies are mapped to the closest available group type.
- Certificate pins, custom CAs, TLS fingerprints, QUIC, Hysteria rates/obfuscation and port hopping have core-specific formats and limits. Unsupported or ambiguous settings may be changed or dropped; some invalid nodes are skipped.
- Several Xray configs become one target config. Their proxy nodes are combined, but global DNS/settings cannot be merged perfectly, and conflicting routes are resolved by precedence. A config with no usable proxy may produce no target config.

## Xray to share links

Links are generated for VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP(S), Hysteria, Hysteria2 and TUIC, when the client link format can represent the node.

- Link formats cannot carry every Xray setting. Routing, DNS, chains, many `sockopt`/mux options, extra headers and unsupported TLS/transport parameters are left out and may be reported.
- Nodes without a usable link form are returned as configuration text where possible; nodes that Xray itself cannot run are skipped. WireGuard and VMess over REALITY have no supported link form here.
- Link compatibility varies by client. A link can be valid yet lose settings or behave differently in a particular app. Target-specific filtering can discard links that the selected core cannot use.
- When several configs are converted, links are combined, but links cannot preserve cross-node routing, DNS or proxy chains.