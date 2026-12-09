use super::super::ProtocolError;
use encoding_rs::GBK;
use md5::{Digest, Md5};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const DRCOM_PORT: u16 = 61440;
pub const KEEP_ALIVE_VERSION: [u8; 2] = [0xdc, 0x02];
pub const AUTH_VERSION: [u8; 2] = [0x31, 0x00];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeReply {
    pub kind: u8,
    pub seq: u16,
    pub salt: [u8; 4],
    pub client_ip: Option<Ipv4Addr>,
    pub server_ipv6: Option<Ipv6Addr>,
    pub client_ipv6: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginAck {
    pub auth_info: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct LoginPacketParams<'a> {
    pub salt: [u8; 4],
    pub username: &'a str,
    pub password: &'a str,
    pub client_ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub adapter_num: u8,
    pub hostname: &'a str,
    pub primary_dns: Ipv4Addr,
    pub dhcp_server: Ipv4Addr,
    pub secondary_dns: Ipv4Addr,
    pub client_ipv6: Option<Ipv6Addr>,
}

/// Build a 20-byte Dr.COM challenge request (`0x01`).
pub fn build_challenge(seq: u16, kind: u8, prefix: u8) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x01;
    pkt[1] = kind;
    pkt[2..4].copy_from_slice(&seq.to_le_bytes());
    pkt[4] = prefix;
    pkt
}

/// Parse a `0x02` challenge reply from the AC.
pub fn parse_challenge(buf: &[u8]) -> Result<ChallengeReply, ProtocolError> {
    if buf.len() < 8 || buf[0] != 0x02 {
        return Err(ProtocolError::InvalidPacket(format!(
            "非挑战应答报文 (len={})",
            buf.len()
        )));
    }
    let kind = buf[1];
    let seq = u16::from_le_bytes([buf[2], buf[3]]);
    let mut salt = [0u8; 4];
    salt.copy_from_slice(&buf[4..8]);

    let client_ip = if buf.len() >= 24 {
        Some(Ipv4Addr::new(buf[20], buf[21], buf[22], buf[23]))
    } else {
        None
    };

    let server_ipv6 = if buf.len() >= 60 {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&buf[44..60]);
        let ip6 = Ipv6Addr::from(raw);
        if ip6.is_unspecified() {
            None
        } else {
            Some(ip6)
        }
    } else {
        None
    };

    let client_ipv6 = if buf.len() >= 76 {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&buf[60..76]);
        let ip6 = Ipv6Addr::from(raw);
        if ip6.is_unspecified() {
            None
        } else {
            Some(ip6)
        }
    } else {
        None
    };

    Ok(ChallengeReply {
        kind,
        seq,
        salt,
        client_ip,
        server_ipv6,
        client_ipv6,
    })
}

/// Compute `MD5(prefix[0..2] || salt[0..4] || password)`.
pub fn md5_a(prefix: [u8; 2], salt: [u8; 4], password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(prefix);
    hasher.update(salt);
    hasher.update(password.as_bytes());
    hasher.finalize().into()
}

/// Compute `(MD5A[0..6] as big-endian) XOR (MAC[0..6] as big-endian)`.
pub fn mac_xor_md5a(md5a: &[u8; 16], mac: &[u8; 6]) -> [u8; 6] {
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = md5a[i] ^ mac[i];
    }
    out
}

/// Compute `MD5(0x01 || password || salt[0..4] || 0x00 * 4)`.
pub fn md5_b(salt: [u8; 4], password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update([0x01]);
    hasher.update(password.as_bytes());
    hasher.update(salt);
    hasher.update([0u8; 4]);
    hasher.finalize().into()
}

/// Build the full Dr.COM 6.0 `03 01` login packet (IPv4-only or IPv4+IPv6 dual-stack).
pub fn build_login_330(p: &LoginPacketParams<'_>) -> Vec<u8> {
    let user_bytes = p.username.as_bytes();
    let user_len = user_bytes.len().min(36);
    let pwd_bytes = p.password.as_bytes();
    let ror_len = pwd_bytes.len().min(16);

    let md5a = md5_a([0x03, 0x01], p.salt, p.password);
    let mac_xor = mac_xor_md5a(&md5a, &p.mac);
    let md5b = md5_b(p.salt, p.password);

    // Base 310 + 2 (AUTH_VERSION) + 2 (00, ror_len) + ror_len + 2 (02 0c) + 4 (csum) + 2 (00 00) + 6 (MAC)
    // + optional 18 (80 10 + 16B IPv6) + 3 (tail zeros)
    let ext_len = if p.client_ipv6.is_some() { 18 } else { 0 };
    let total_len = 328 + ror_len + ext_len + 3;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x03;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = ((user_len + 20) & 0xff) as u8;
    pkt[4..20].copy_from_slice(&md5a);
    pkt[20..20 + user_len].copy_from_slice(&user_bytes[..user_len]);
    pkt[56] = 0x20; // CONTROLCHECKSTATUS
    pkt[57] = p.adapter_num;
    pkt[58..64].copy_from_slice(&mac_xor);
    pkt[64..80].copy_from_slice(&md5b);
    pkt[80] = 0x01; // IP count
    pkt[81..85].copy_from_slice(&p.client_ip.octets());
    // [85..97] reserved 3 IPv4 slots (zeros)

    // [97..105] MD5C = MD5(pkt[0..97] || 0x14 0x00 0x07 0x0b)[0..8]
    let mut md5c_hasher = Md5::new();
    md5c_hasher.update(&pkt[0..97]);
    md5c_hasher.update([0x14, 0x00, 0x07, 0x0b]);
    let md5c: [u8; 16] = md5c_hasher.finalize().into();
    pkt[97..105].copy_from_slice(&md5c[0..8]);

    pkt[105] = 0x01; // IPDOG
    // [106..110] zeros

    let host_bytes = p.hostname.as_bytes();
    let host_len = host_bytes.len().min(32);
    pkt[110..110 + host_len].copy_from_slice(&host_bytes[..host_len]);

    pkt[142..146].copy_from_slice(&p.primary_dns.octets());
    pkt[146..150].copy_from_slice(&p.dhcp_server.octets());
    pkt[150..154].copy_from_slice(&p.secondary_dns.octets());

    // [162..310] OSVersionInfo (148 bytes, Dr.COM 6.0 Windows layout)
    pkt[162..166].copy_from_slice(&0x0000_0094u32.to_le_bytes());
    pkt[166..170].copy_from_slice(&0x0000_000au32.to_le_bytes());
    pkt[170..174].copy_from_slice(&0x0000_0000u32.to_le_bytes());
    pkt[174..178].copy_from_slice(&0x0000_4a65u32.to_le_bytes());
    pkt[178..182].copy_from_slice(&0x0000_0002u32.to_le_bytes());

    // [310..312] AUTH_VERSION
    pkt[310..312].copy_from_slice(&AUTH_VERSION);
    pkt[312] = 0x00;
    pkt[313] = ror_len as u8;
    for i in 0..ror_len {
        pkt[314 + i] = (md5a[i] ^ pwd_bytes[i]).rotate_left(3);
    }

    let mut pos = 314 + ror_len;
    pkt[pos] = 0x02;
    pkt[pos + 1] = 0x0c;
    // [pos+2..pos+6] checksum zeros, [pos+6..pos+8] zeros
    pos += 8;
    pkt[pos..pos + 6].copy_from_slice(&p.mac);
    pos += 6;

    if let Some(ip6) = p.client_ipv6 {
        pkt[pos] = 0x80;
        pkt[pos + 1] = 0x10;
        pkt[pos + 2..pos + 18].copy_from_slice(&ip6.octets());
    }

    pkt
}

/// Parse `0x04` success or `0x05` failure reply to `03 01` login.
pub fn parse_login_reply(buf: &[u8]) -> Result<LoginAck, ProtocolError> {
    if buf.is_empty() {
        return Err(ProtocolError::InvalidPacket("空登录应答".into()));
    }
    match buf[0] {
        0x04 => {
            if buf.len() < 39 {
                return Err(ProtocolError::InvalidPacket(format!(
                    "0x04 登录成功应答过短 (len={})",
                    buf.len()
                )));
            }
            let mut auth_info = [0u8; 16];
            auth_info.copy_from_slice(&buf[23..39]);
            Ok(LoginAck { auth_info })
        }
        0x05 => {
            let code = buf.get(4).copied().unwrap_or(0);
            let msg = decode_error_message(code, buf);
            Err(ProtocolError::Rejected { code, message: msg })
        }
        other => Err(ProtocolError::InvalidPacket(format!(
            "非预期登录应答头 0x{other:02x}"
        ))),
    }
}

fn decode_error_message(code: u8, buf: &[u8]) -> String {
    let known = match code {
        0x01 => Some("账号或密码错误"),
        0x02 => Some("账号正在其他设备使用"),
        0x03 => Some("此账号只能在指定地址使用"),
        0x04 => Some("账户费用超支或余额不足"),
        0x05 => Some("账号已暂停使用"),
        0x0b => Some("IP 或 MAC 地址与绑定不符"),
        0x14 => Some("当前时段不允许上网"),
        0x15 => Some("客户端需要认证"),
        0x16 => Some("非允许的客户端版本"),
        _ => None,
    };

    if buf.len() > 8 {
        let raw_text = &buf[5..];
        let trimmed: Vec<u8> = raw_text
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .filter(|&b| b >= 0x20)
            .collect();
        if !trimmed.is_empty() {
            let (decoded, _, _) = GBK.decode(&trimmed);
            let s = decoded.trim().to_string();
            if !s.is_empty() {
                return match known {
                    Some(k) => format!("{k} ({s})"),
                    None => s,
                };
            }
        }
    }

    known
        .map(str::to_string)
        .unwrap_or_else(|| format!("未知认证错误 (0x{code:02x})"))
}

/// Build an 80-byte `06 01` logout packet (verified against capture `[10]`).
pub fn build_logout_80(
    salt: [u8; 4],
    username: &str,
    password: &str,
    mac: [u8; 6],
    auth_info: [u8; 16],
) -> [u8; 80] {
    let mut pkt = [0u8; 80];
    let md5a = md5_a([0x06, 0x01], salt, password);
    let mac_xor = mac_xor_md5a(&md5a, &mac);
    let user_bytes = username.as_bytes();
    let user_len = user_bytes.len().min(36);

    pkt[0] = 0x06;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = ((user_len + 20) & 0xff) as u8;
    pkt[4..20].copy_from_slice(&md5a);
    pkt[20..20 + user_len].copy_from_slice(&user_bytes[..user_len]);
    pkt[56] = 0x20;
    pkt[57] = 0x02;
    pkt[58..64].copy_from_slice(&mac_xor);
    pkt[64..80].copy_from_slice(&auth_info);
    pkt
}

/// Build 38-byte `0xff` keepalive packet #1 (verified against captures `[17]` & `[23]`).
pub fn build_alive_pkt1(md5a: [u8; 16], auth_info: [u8; 16], time_seq: u16) -> [u8; 38] {
    let mut pkt = [0u8; 38];
    pkt[0] = 0xff;
    pkt[1..17].copy_from_slice(&md5a);
    // [17..20] = 0x00, 0x00, 0x00
    pkt[20..36].copy_from_slice(&auth_info);
    pkt[36..38].copy_from_slice(&time_seq.to_le_bytes());
    pkt
}

/// Compute Dr.COM keepalive type=3 4-byte checksum: `(XOR of 16-bit LE words) * 711`.
pub fn keepalive2_checksum(pkt: &[u8; 40]) -> u32 {
    let mut acc: u32 = 0;
    for chunk in pkt.chunks_exact(2) {
        let w = u16::from_le_bytes([chunk[0], chunk[1]]) as u32;
        acc ^= w;
    }
    acc.wrapping_mul(711)
}

/// Build 40-byte `0x07` keepalive packet #2 (`kind` is `1` or `3`).
pub fn build_alive_pkt2(
    counter: u8,
    kind: u8,
    ran: [u8; 2],
    tail: [u8; 4],
    client_ip: Ipv4Addr,
) -> [u8; 40] {
    let mut pkt = [0u8; 40];
    pkt[0] = 0x07;
    pkt[1] = counter;
    pkt[2] = 0x28;
    pkt[3] = 0x00;
    pkt[4] = 0x0b;
    pkt[5] = kind;
    pkt[6..8].copy_from_slice(&KEEP_ALIVE_VERSION);
    pkt[8..10].copy_from_slice(&ran);
    pkt[16..20].copy_from_slice(&tail);

    if kind == 3 {
        pkt[28..32].copy_from_slice(&client_ip.octets());
        let csum = keepalive2_checksum(&pkt);
        pkt[24..28].copy_from_slice(&csum.to_le_bytes());
    }
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_matches_capture_08_and_13() {
        let c1 = build_challenge(0x07c9, 0x04, 0x31);
        assert_eq!(
            hex_encode(&c1),
            "0104c90731000000000000000000000000000000"
        );
        let c2 = build_challenge(0x081b, 0x05, 0x31);
        assert_eq!(
            hex_encode(&c2),
            "01051b0831000000000000000000000000000000"
        );
    }

    #[test]
    fn parse_challenge_extracts_salt_and_ipv6() {
        let raw = hex_decode(
            "02051b081065a30001000100f303e8f0000000000a061915f000a8a80000e659f16700000000dc020000010020010da840150fa3000000000000000200000000000000000000000000000000"
        );
        let reply = parse_challenge(&raw).unwrap();
        assert_eq!(reply.kind, 0x05);
        assert_eq!(reply.seq, 0x081b);
        assert_eq!(reply.salt, [0x10, 0x65, 0xa3, 0x00]);
        assert_eq!(reply.client_ip, Some(Ipv4Addr::new(10, 6, 25, 21)));
        assert_eq!(
            reply.server_ipv6,
            Some("2001:da8:4015:fa3::2".parse::<Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn parse_challenge_extracts_client_ipv6_from_v6_reply() {
        let raw = hex_decode(
            "0202d2a6d204000001000100f303e8f00000000000000000ed1ea8a80000e659f16700000000dc020000010020010da840150fa3000000000000000220010da84015031188bcd29bbfedbf3b"
        );
        let reply = parse_challenge(&raw).unwrap();
        assert_eq!(
            reply.server_ipv6,
            Some("2001:da8:4015:fa3::2".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(
            reply.client_ipv6,
            Some("2001:da8:4015:311:88bc:d29b:bfed:bf3b".parse::<Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn login_dual_stack_matches_362_length_and_ipv6_tlv() {
        let params = LoginPacketParams {
            salt: [0x10, 0x65, 0xa3, 0x00],
            username: "202600000001",
            password: "test-password", // 13 bytes -> dual-stack 362 bytes
            client_ip: Ipv4Addr::new(10, 6, 25, 21),
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            adapter_num: 0x02,
            hostname: "DESKTOP-TEST",
            primary_dns: Ipv4Addr::new(114, 114, 114, 114),
            dhcp_server: Ipv4Addr::UNSPECIFIED,
            secondary_dns: Ipv4Addr::UNSPECIFIED,
            client_ipv6: None,
        };
        let pkt_v4 = build_login_330(&params);
        assert_eq!(pkt_v4.len(), 344);
        assert_eq!(&pkt_v4[0..4], &[0x03, 0x01, 0x00, 32]);
        assert_eq!(&pkt_v4[20..32], b"202600000001");
        assert_eq!(pkt_v4[56], 0x20);
        assert_eq!(pkt_v4[57], 0x02);
        assert_eq!(pkt_v4[80], 0x01);
        assert_eq!(&pkt_v4[81..85], &[10, 6, 25, 21]);
        assert_eq!(pkt_v4[105], 0x01);
        assert_eq!(&pkt_v4[110..122], b"DESKTOP-TEST");
        assert_eq!(&pkt_v4[142..146], &[114, 114, 114, 114]);
        assert_eq!(&pkt_v4[310..312], &AUTH_VERSION);
        assert_eq!(pkt_v4[313], 13);
        assert_eq!(&pkt_v4[335..341], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

        let ip6: Ipv6Addr = "2001:da8:4015:311:88bc:d29b:bfed:bf3b".parse().unwrap();
        let mut params_v6 = params.clone();
        params_v6.client_ipv6 = Some(ip6);
        let pkt_v6 = build_login_330(&params_v6);
        assert_eq!(pkt_v6.len(), 362);
        assert_eq!(&pkt_v6[335..341], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(&pkt_v6[341..343], &[0x80, 0x10]);
        assert_eq!(&pkt_v6[343..359], &ip6.octets());
    }

    #[test]
    fn parse_login_ack_and_gbk_error() {
        let ack_raw = hex_decode(
            "0400000500c9030100e2c1961e00000000ff00000000004472636fc0a8fff96b9c0a06191501bbb00500030110"
        );
        let ack = parse_login_reply(&ack_raw).unwrap();
        assert_eq!(
            hex_encode(&ack.auth_info),
            "4472636fc0a8fff96b9c0a06191501bb"
        );
        assert_eq!(&ack.auth_info[0..4], b"Drco");

        // 0x05 error with GBK "客户端需要认证"
        let (gbk_bytes, _, _) = GBK.encode("客户端需要认证");
        let mut err_raw = vec![0x05, 0x00, 0x00, 0x05, 0x15];
        err_raw.extend_from_slice(&gbk_bytes);
        err_raw.push(0x00);
        let err = parse_login_reply(&err_raw).unwrap_err();
        match err {
            ProtocolError::Rejected { code, message } => {
                assert_eq!(code, 0x15);
                assert!(message.contains("客户端需要认证"), "got {message}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn alive_pkt1_matches_capture_17() {
        let md5a: [u8; 16] = hex_decode("cfa0552f2e32c70349bf16128e8514bb")
            .try_into()
            .unwrap();
        let auth_info: [u8; 16] = hex_decode("4472636fc0a8fff96b9c0a06191501bb")
            .try_into()
            .unwrap();
        let pkt = build_alive_pkt1(md5a, auth_info, 0x081c);
        assert_eq!(
            hex_encode(&pkt),
            "ffcfa0552f2e32c70349bf16128e8514bb0000004472636fc0a8fff96b9c0a06191501bb1c08"
        );
    }

    #[test]
    fn alive_pkt2_matches_captures_19_21_27() {
        let p19 = build_alive_pkt2(
            0xb3,
            1,
            [0xc9, 0x6d],
            [0x3e, 0x56, 0x40, 0x27],
            Ipv4Addr::new(10, 6, 25, 21),
        );
        assert_eq!(
            hex_encode(&p19),
            "07b328000b01dc02c96d0000000000003e5640270000000000000000000000000000000000000000"
        );

        let p21 = build_alive_pkt2(
            0xb4,
            3,
            [0xc9, 0x6d],
            [0xf3, 0x59, 0x40, 0x27],
            Ipv4Addr::new(10, 6, 25, 21),
        );
        assert_eq!(
            hex_encode(&p21),
            "07b428000b03dc02c96d000000000000f359402700000000b745f8010a0619150000000000000000"
        );

        let p27 = build_alive_pkt2(
            0xb6,
            3,
            [0x2b, 0x6e],
            [0x1f, 0x5b, 0x40, 0x27],
            Ipv4Addr::new(10, 6, 25, 21),
        );
        assert_eq!(
            hex_encode(&p27),
            "07b628000b03dc022b6e0000000000001f5b4027000000009933fb010a0619150000000000000000"
        );
    }

    #[test]
    fn logout_80_matches_structure() {
        let auth_info: [u8; 16] = hex_decode("4472636fc0a8fff993880a06191501c6")
            .try_into()
            .unwrap();
        let pkt = build_logout_80(
            [0x0c, 0x65, 0xa3, 0x00],
            "202600000001",
            "secret",
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            auth_info,
        );
        assert_eq!(pkt.len(), 80);
        assert_eq!(&pkt[0..4], &[0x06, 0x01, 0x00, 0x20]);
        assert_eq!(&pkt[20..32], b"202600000001");
        assert_eq!(&pkt[64..80], &auth_info);
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
