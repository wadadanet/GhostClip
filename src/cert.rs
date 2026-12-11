use std::net::IpAddr;

/// メモリ上に生成された自己署名証明書と秘密鍵（PEM 形式）。
/// Zero Persistence 要件に従い、ディスクには一切書き出さない。
pub struct GeneratedCert {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

/// 起動時に自己署名 TLS 証明書をメモリ上で生成する。
/// SAN（Subject Alternative Names）には `localhost`, `127.0.0.1` および
/// 検出した LAN IP（指定がある場合）を登録する。
pub fn generate_self_signed_cert(
    lan_ip: Option<IpAddr>,
) -> Result<GeneratedCert, rcgen::Error> {
    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];

    if let Some(ip) = lan_ip {
        let ip_str = ip.to_string();
        if !sans.contains(&ip_str) {
            sans.push(ip_str);
        }
    }

    let certified = rcgen::generate_simple_self_signed(sans)?;
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.signing_key.serialize_pem().into_bytes();

    Ok(GeneratedCert { cert_pem, key_pem })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn generates_valid_pem_without_lan_ip() {
        let cert = generate_self_signed_cert(None).expect("証明書生成に成功すること");
        let cert_str = std::str::from_utf8(&cert.cert_pem).expect("UTF-8 PEM であること");
        let key_str = std::str::from_utf8(&cert.key_pem).expect("UTF-8 PEM であること");

        assert!(cert_str.contains("-----BEGIN CERTIFICATE-----"));
        assert!(cert_str.contains("-----END CERTIFICATE-----"));
        assert!(key_str.contains("-----BEGIN PRIVATE KEY-----"));
        assert!(key_str.contains("-----END PRIVATE KEY-----"));
    }

    #[test]
    fn generates_valid_pem_with_lan_ip() {
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let cert = generate_self_signed_cert(Some(lan)).expect("LAN IP 付き証明書生成に成功すること");
        assert!(!cert.cert_pem.is_empty());
        assert!(!cert.key_pem.is_empty());
    }
}
