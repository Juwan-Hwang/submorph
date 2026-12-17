/**
 * Demo input. Every host is under example.com and every credential is fake.
 * It mixes protocols and transports so each target drops something and the
 * Diagnostics and Matrix tabs have content to show.
 */
export const SAMPLE_INPUT = `# Demo subscription — fake servers on example.com
mixed-port: 7890
proxies:
  - { name: "🇭🇰 HK 01", type: ss, server: hk1.example.com, port: 8388, cipher: aes-128-gcm, password: demo-only }
  - { name: "🇭🇰 HK 02 SS2022", type: ss, server: hk2.example.com, port: 8389, cipher: 2022-blake3-aes-128-gcm, password: ZGVtby1vbmx5LWtleQ== }
  - { name: "🇯🇵 JP VMess WS", type: vmess, server: jp1.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, tls: true, network: ws }
  - { name: "🇯🇵 JP VLESS Reality", type: vless, server: jp2.example.com, port: 443, uuid: 66666666-7777-8888-9999-000000000000, network: tcp, tls: true }
  - { name: "🇸🇬 SG Trojan gRPC", type: trojan, server: sg1.example.com, port: 443, password: demo-only, network: grpc }
  - { name: "🇺🇸 US Hysteria2", type: hysteria2, server: us1.example.com, port: 8443, password: demo-only }
  - { name: "🇺🇸 US TUIC", type: tuic, server: us2.example.com, port: 8443, uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, password: demo-only }
  - { name: "🇩🇪 DE AnyTLS", type: anytls, server: de1.example.com, port: 443, password: demo-only }
  - { name: "🇬🇧 UK SSR", type: ssr, server: uk1.example.com, port: 9000, cipher: aes-256-cfb, password: demo-only, obfs: plain, protocol: origin }
  - { name: "🇫🇷 FR WireGuard", type: wireguard, server: fr1.example.com, port: 51820, private-key: ZmFrZS1kZW1vLWtleQ==, public-key: ZmFrZS1kZW1vLXB1Yg==, ip: 10.0.0.2 }
  - { name: "🏠 Home SSH", type: ssh, server: home.example.com, port: 22, username: demo, password: demo-only }
proxy-groups:
  - { name: Proxy, type: select, proxies: ["🇭🇰 HK 01", "🇭🇰 HK 02 SS2022", "🇯🇵 JP VMess WS", "🇯🇵 JP VLESS Reality", "🇸🇬 SG Trojan gRPC", "🇺🇸 US Hysteria2", "🇺🇸 US TUIC", "🇩🇪 DE AnyTLS", "🇬🇧 UK SSR", "🇫🇷 FR WireGuard", "🏠 Home SSH"] }
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
`;

/** A fake remote subscription URL for share-link demos. */
export const SAMPLE_URL = 'https://sub.example.com/api/v1/client/subscribe?token=demo';
