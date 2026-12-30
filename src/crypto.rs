//! RSA 密码加密、设备活动券 AES-128-ECB 加密与宿主随机源桥接。

use crate::{COUPON_AES_KEY, RSA_SPKI};
use agent2api_wasm_sdk::{self as sdk, json, Error, Result};
use base64::Engine;

struct HostRng;

impl rand_core::RngCore for HostRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        let _ = self.try_fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        let _ = self.try_fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let _ = self.try_fill_bytes(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        let raw = sdk::host("random.bytes", json!({ "length": dest.len() }))
            .map_err(|_| rand_core::Error::new("host random unavailable"))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw.as_str().unwrap_or(""))
            .map_err(|_| rand_core::Error::new("host random invalid"))?;
        if bytes.len() != dest.len() {
            return Err(rand_core::Error::new("host random length invalid"));
        }
        dest.copy_from_slice(&bytes);
        Ok(())
    }
}

impl rand_core::CryptoRng for HostRng {}

#[cfg(target_arch = "wasm32")]
pub(crate) fn host_getrandom(dest: &mut [u8]) -> std::result::Result<(), getrandom::Error> {
    rand_core::RngCore::try_fill_bytes(&mut HostRng, dest).map_err(|_| getrandom::Error::UNEXPECTED)
}

pub(crate) fn rsa_encrypt_password(password: &str) -> Result<String> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::RandomizedEncryptor;
    let der = base64::engine::general_purpose::STANDARD.decode(RSA_SPKI)
        .map_err(|_| Error::http(500, "内置 RSA 公钥无效"))?;
    let public = rsa::RsaPublicKey::from_public_key_der(&der)
        .map_err(|_| Error::http(500, "内置 RSA 公钥解析失败"))?;
    let key = rsa::pkcs1v15::EncryptingKey::new(public);
    if password.len() > 53 {
        return Err(Error::http(400, "密码过长（RSA-512 上限 53 字节）"));
    }
    let cipher = key.encrypt_with_rng(&mut HostRng, password.as_bytes())
        .map_err(|_| Error::http(500, "密码 RSA 加密失败"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(cipher))
}

/// 设备活动券：AES-128-ECB / Pkcs7 / base64，与桌面端 crypto-js 参数逐字一致。
pub(crate) fn coupon_code(serial: &str) -> Result<String> {
    use aes::Aes128;
    use cipher::{BlockEncryptMut, KeyInit};
    let enc = ecb::Encryptor::<Aes128>::new_from_slice(COUPON_AES_KEY)
        .map_err(|_| Error::http(500, "活动券 AES 密钥无效"))?;
    let out = enc.encrypt_padded_vec_mut::<cipher::block_padding::Pkcs7>(serial.as_bytes());
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}
