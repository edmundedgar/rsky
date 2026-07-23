use crate::account_manager::helpers::auth::{create_service_jwt, ServiceJwtParams};
use anyhow::{anyhow, bail, Result};
use atrium_api::xrpc::http::HeaderMap;
use base64ct::{Base64UrlUnpadded, Encoding};
use reqwest::header::{HeaderValue, AUTHORIZATION};
use rsky_crypto::types::VerifyOptions;
use rsky_crypto::verify::verify_signature;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};

pub struct ServiceJwtPayload {
    pub iss: String,
    pub aud: String,
    pub exp: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct JwtPayload {
    pub iss: String,
    pub aud: String,
    pub exp: u64,
}

pub async fn create_service_auth_headers(params: ServiceJwtParams) -> Result<HeaderMap> {
    let jwt = create_service_jwt(params).await?;
    let jwt_str = format!("Bearer {jwt}");
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_str(&jwt_str)?);
    Ok(headers)
}

pub fn parse_b64_url_to_json(b64: &str) -> Result<JwtPayload> {
    Ok(serde_json::from_slice::<JwtPayload>(
        Base64UrlUnpadded::decode_vec(b64)
            .map_err(|err| anyhow!(err.to_string()))?
            .as_slice(),
    )?)
}

pub fn parse_payload(b64: &str) -> Result<JwtPayload> {
    let payload = parse_b64_url_to_json(b64)?;
    Ok(payload)
}

#[tracing::instrument(skip_all)]
pub async fn verify_jwt<G>(
    jwt_str: String,
    own_did: Option<String>, // None indicates to skip the audience check
    get_signing_key: G,
) -> Result<ServiceJwtPayload>
where
    G: Fn(String, bool) -> Result<String>,
{
    let parts = jwt_str.split(".").collect::<Vec<&str>>();
    match (parts.first(), parts.get(1), parts.get(2)) {
        (Some(_), Some(parts_1), Some(sig)) if parts.len() == 3 => {
            let parts_1 = *parts_1;
            let sig = *sig;
            let payload = parse_payload(parts_1)?;
            // exp is seconds since epoch, per every atproto client that sends one.
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("timestamp since UNIX epoch")
                .as_secs();
            if now > payload.exp {
                bail!("JwtExpired: jwt expired")
            }
            if own_did.is_some() && payload.aud != own_did.unwrap() {
                bail!("BadJwtAudience: jwt audience does not match service did")
            }
            let msg_digest = Sha256::digest(parts[0..2].join(".").into_bytes());
            let sig_bytes = Base64UrlUnpadded::decode_vec(sig)
                .map_err(|err| anyhow!(err.to_string()))?;
            let verify_signature_with_key = |key: String| -> Result<bool> {
                verify_signature(
                    &key,
                    msg_digest.as_slice(),
                    sig_bytes.as_slice(),
                    Some(VerifyOptions {
                        allow_malleable_sig: Some(true),
                    }),
                )
            };

            let signing_key = get_signing_key(payload.iss.clone(), false)?;

            let mut valid_sig: bool = match verify_signature_with_key(signing_key.clone()) {
                Ok(is_valid) => is_valid,
                Err(err) => {
                    tracing::error!("Error received: {}", err);
                    bail!("BadJwtSignature: could not verify jwt signature")
                }
            };

            if !valid_sig {
                // get fresh signing key in case it failed due to a recent rotation
                let fresh_signing_key = get_signing_key(payload.iss.clone(), true)?;
                valid_sig = if fresh_signing_key != signing_key {
                    match verify_signature_with_key(fresh_signing_key) {
                        Ok(is_valid) => is_valid,
                        Err(err) => {
                            tracing::error!("Error received: {}", err);
                            bail!("BadJwtSignature: could not verify jwt signature")
                        }
                    }
                } else {
                    false
                };
            }

            if !valid_sig {
                bail!("BadJwtSignature: jwt signature does not match jwt issuer")
            }

            Ok(ServiceJwtPayload {
                iss: payload.iss,
                aud: payload.aud,
                exp: Some(Duration::from_secs(payload.exp)),
            })
        }
        _ => bail!("BadJwt: poorly formatted jwt"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space_auth::sign_with_keypair;
    use rsky_crypto::utils::encode_did_key;
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    fn keypair() -> Keypair {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x42u8; 32]).unwrap())
    }

    fn b64url(bytes: &[u8]) -> String {
        Base64UrlUnpadded::encode_string(bytes)
    }

    // Real base64url payloads are essentially never a multiple of 4 chars, so
    // they're missing padding a standard (non-url) base64 decoder requires.
    #[test]
    fn parse_payload_decodes_unpadded_base64url() {
        let json = r#"{"iss":"did:plc:abc","aud":"did:web:test","exp":1}"#;
        let payload = parse_payload(&b64url(json.as_bytes())).unwrap();
        assert_eq!(payload.iss, "did:plc:abc");
    }

    #[tokio::test]
    async fn verify_jwt_accepts_a_real_service_auth_token() {
        let kp = keypair();
        let did_key = encode_did_key(&kp.public_key());

        let header = b64url(br#"{"typ":"JWT","alg":"ES256K"}"#);
        let exp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        let payload = b64url(
            format!(r#"{{"iss":"did:plc:test","aud":"did:web:test","exp":{exp}}}"#).as_bytes(),
        );
        let signing_input = format!("{header}.{payload}");
        let sig = sign_with_keypair(&kp, signing_input.as_bytes()).unwrap();
        let jwt = format!("{signing_input}.{}", b64url(&sig));

        let result = verify_jwt(jwt, Some("did:web:test".to_string()), move |_, _| {
            Ok(did_key.clone())
        })
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
    }
}
