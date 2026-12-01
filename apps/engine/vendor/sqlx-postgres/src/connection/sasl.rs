use crate::connection::stream::PgStream;
use crate::error::Error;
use crate::message::{Authentication, AuthenticationSasl, SaslInitialResponse, SaslResponse};
use crate::options::ChannelBinding;
use crate::rt;
use crate::PgConnectOptions;
use hmac::{Hmac, Mac};
use hmac::{HmacReset, KeyInit};
use sha2::{Digest, Sha256, Sha384, Sha512};
use stringprep::saslprep;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use rand::RngExt;

const CHANNEL_ATTR: &str = "c";
const USERNAME_ATTR: &str = "n";
const CLIENT_PROOF_ATTR: &str = "p";
const NONCE_ATTR: &str = "r";

pub(crate) async fn authenticate(
    stream: &mut PgStream,
    options: &PgConnectOptions,
    data: AuthenticationSasl,
) -> Result<(), Error> {
    let mut has_sasl = false;
    let mut has_sasl_plus = false;

    for mechanism in data.mechanisms() {
        match mechanism {
            "SCRAM-SHA-256" => {
                has_sasl = true;
            }

            "SCRAM-SHA-256-PLUS" => {
                has_sasl_plus = true;
            }

            _ => {}
        }
    }

    if !has_sasl {
        return Err(err_protocol!("server does not support SCRAM-SHA-256"));
    }

    let channel_binding_mode = options.ssl_options.channel_binding;
    if channel_binding_mode == ChannelBinding::Require && !has_sasl_plus {
        return Err(Error::protocol(
            "channel binding required but server does not support SCRAM-SHA-256-PLUS",
        ));
    }

    let (has_tls, peer_certificate) = stream.tls_channel_binding_info();
    let binding_result = if channel_binding_mode == ChannelBinding::Disable {
        Ok(None)
    } else if let Some(certificate) = peer_certificate.as_deref() {
        tls_server_end_point_hash(certificate).map(Some)
    } else if has_tls {
        Err("no peer certificates for channel binding")
    } else {
        Ok(None)
    };
    if channel_binding_mode == ChannelBinding::Require {
        match &binding_result {
            Err(error) => {
                return Err(Error::protocol(format!(
                    "channel binding required but failed to get server certificate hash: {error}"
                )));
            }
            Ok(None) => {
                return Err(Error::protocol(
                    "channel binding required but channel binding data is not available",
                ));
            }
            Ok(Some(_)) => {}
        }
    }
    let binding_data = binding_result.ok().flatten();
    let plus = has_tls && has_sasl_plus && binding_data.is_some();
    let gs2_header = if plus {
        "p=tls-server-end-point,,"
    } else if has_tls && channel_binding_mode != ChannelBinding::Disable {
        "y,,"
    } else {
        "n,,"
    };

    // channel-binding = "c=" base64
    let mut channel_binding = format!("{CHANNEL_ATTR}=");
    let mut binding_input = gs2_header.as_bytes().to_vec();
    if plus {
        binding_input.extend_from_slice(binding_data.as_deref().unwrap_or_default());
    }
    BASE64_STANDARD.encode_string(binding_input, &mut channel_binding);

    // "n=" saslname ;; Usernames are prepared using SASLprep.
    let username = format!("{}={}", USERNAME_ATTR, options.username);
    let username = match saslprep(&username) {
        Ok(v) => v,
        Err(error) => {
            return Err(Error::Configuration(
                format!("Failed to saslprep username: {:?}", error).into(),
            ))
        }
    };

    // nonce = "r=" c-nonce [s-nonce] ;; Second part provided by server.
    let nonce = gen_nonce();

    // client-first-message-bare = [reserved-mext ","] username "," nonce ["," extensions]
    let client_first_message_bare = format!("{username},{nonce}");

    let client_first_message = format!("{gs2_header}{client_first_message_bare}");

    stream
        .send(SaslInitialResponse {
            response: &client_first_message,
            plus,
        })
        .await?;

    let cont = match stream.recv_expect().await? {
        Authentication::SaslContinue(data) => data,

        auth => {
            return Err(err_protocol!(
                "expected SASLContinue but received {:?}",
                auth
            ));
        }
    };

    // Normalize(password):
    let password = options.password.as_deref().unwrap_or_default();
    let password = match saslprep(password) {
        Ok(v) => v,
        Err(error) => {
            return Err(Error::Configuration(
                format!("Failed to saslprep password: {:?}", error).into(),
            ))
        }
    };

    // SaltedPassword := Hi(Normalize(password), salt, i)
    let salted_password = hi(&password, &cont.salt, cont.iterations).await?;

    // ClientKey := HMAC(SaltedPassword, "Client Key")
    let mut mac = Hmac::<Sha256>::new_from_slice(&salted_password).map_err(Error::protocol)?;
    mac.update(b"Client Key");

    let client_key = mac.finalize().into_bytes();

    // StoredKey := H(ClientKey)
    let stored_key = Sha256::digest(client_key);

    // client-final-message-without-proof
    let client_final_message_wo_proof = format!(
        "{channel_binding},r={nonce}",
        channel_binding = channel_binding,
        nonce = &cont.nonce
    );

    // AuthMessage := client-first-message-bare + "," + server-first-message + "," + client-final-message-without-proof
    let auth_message = format!(
        "{client_first_message_bare},{server_first_message},{client_final_message_wo_proof}",
        client_first_message_bare = client_first_message_bare,
        server_first_message = cont.message,
        client_final_message_wo_proof = client_final_message_wo_proof
    );

    // ClientSignature := HMAC(StoredKey, AuthMessage)
    let mut mac = Hmac::<Sha256>::new_from_slice(&stored_key).map_err(Error::protocol)?;
    mac.update(auth_message.as_bytes());

    let client_signature = mac.finalize().into_bytes();

    // ClientProof := ClientKey XOR ClientSignature
    let client_proof: Vec<u8> = client_key
        .iter()
        .zip(client_signature.iter())
        .map(|(&a, &b)| a ^ b)
        .collect();

    // ServerKey := HMAC(SaltedPassword, "Server Key")
    let mut mac = Hmac::<Sha256>::new_from_slice(&salted_password).map_err(Error::protocol)?;
    mac.update(b"Server Key");

    let server_key = mac.finalize().into_bytes();

    // ServerSignature := HMAC(ServerKey, AuthMessage)
    let mut mac = Hmac::<Sha256>::new_from_slice(&server_key).map_err(Error::protocol)?;
    mac.update(auth_message.as_bytes());

    // client-final-message = client-final-message-without-proof "," proof
    let mut client_final_message = format!("{client_final_message_wo_proof},{CLIENT_PROOF_ATTR}=");
    BASE64_STANDARD.encode_string(client_proof, &mut client_final_message);

    stream.send(SaslResponse(&client_final_message)).await?;

    let data = match stream.recv_expect().await? {
        Authentication::SaslFinal(data) => data,

        auth => {
            return Err(err_protocol!("expected SASLFinal but received {:?}", auth));
        }
    };

    // authentication is only considered valid if this verification passes
    mac.verify_slice(&data.verifier).map_err(Error::protocol)?;

    Ok(())
}

fn tls_server_end_point_hash(certificate: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (tag, certificate_body, _) =
        read_der_tlv(certificate, 0).ok_or("invalid certificate DER")?;
    if tag != 0x30 {
        return Err("invalid certificate DER");
    }
    let (tag, _, algorithm_offset) =
        read_der_tlv(certificate_body, 0).ok_or("invalid certificate DER")?;
    if tag != 0x30 {
        return Err("invalid certificate DER");
    }
    let (tag, algorithm, _) =
        read_der_tlv(certificate_body, algorithm_offset).ok_or("invalid certificate DER")?;
    if tag != 0x30 {
        return Err("invalid certificate signature algorithm");
    }
    let (tag, oid, params_offset) = read_der_tlv(algorithm, 0).ok_or("invalid signature OID")?;
    if tag != 0x06 {
        return Err("invalid signature OID");
    }

    let digest = match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => 256,
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => 384,
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => 512,
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => {
            pss_digest(algorithm, params_offset)?
        }
        _ => return Err("unsupported certificate signature algorithm"),
    };

    Ok(match digest {
        256 => Sha256::digest(certificate).to_vec(),
        384 => Sha384::digest(certificate).to_vec(),
        512 => Sha512::digest(certificate).to_vec(),
        _ => return Err("unsupported certificate signature hash"),
    })
}

fn pss_digest(algorithm: &[u8], mut offset: usize) -> Result<usize, &'static str> {
    let Some((0x30, params, _)) = read_der_tlv(algorithm, offset) else {
        return Ok(256);
    };
    offset = 0;
    while offset < params.len() {
        let (tag, field, next) =
            read_der_tlv(params, offset).ok_or("invalid RSA-PSS parameters")?;
        offset = next;
        if tag != 0xa0 {
            continue;
        }
        let (0x30, hash_algorithm, _) =
            read_der_tlv(field, 0).ok_or("invalid RSA-PSS hash algorithm")?
        else {
            return Err("invalid RSA-PSS hash algorithm");
        };
        let (0x06, oid, _) = read_der_tlv(hash_algorithm, 0).ok_or("invalid RSA-PSS hash OID")?
        else {
            return Err("invalid RSA-PSS hash OID");
        };
        return match oid {
            [0x2b, 0x0e, 0x03, 0x02, 0x1a]
            | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => Ok(256),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => Ok(384),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => Ok(512),
            _ => Err("unsupported RSA-PSS hash algorithm"),
        };
    }
    Ok(256)
}

fn read_der_tlv(input: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *input.get(offset)?;
    let first_length = *input.get(offset.checked_add(1)?)?;
    let mut cursor = offset + 2;
    let length = if first_length & 0x80 == 0 {
        first_length as usize
    } else {
        let length_bytes = (first_length & 0x7f) as usize;
        if length_bytes == 0 || length_bytes > std::mem::size_of::<usize>() {
            return None;
        }
        let mut length = 0usize;
        for byte in input.get(cursor..cursor.checked_add(length_bytes)?)? {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        cursor += length_bytes;
        length
    };
    let end = cursor.checked_add(length)?;
    Some((tag, input.get(cursor..end)?, end))
}

// nonce is a sequence of random printable bytes
fn gen_nonce() -> String {
    let mut rng = rand::rng();
    let count = rng.random_range(64..128);

    // printable = %x21-2B / %x2D-7E
    // ;; Printable ASCII except ",".
    // ;; Note that any "printable" is also
    // ;; a valid "value".
    let nonce: String = std::iter::repeat(())
        .map(|()| {
            let mut c = rng.random_range(0x21u8..0x7F);

            while c == 0x2C {
                c = rng.random_range(0x21u8..0x7F);
            }

            c
        })
        .take(count)
        .map(|c| c as char)
        .collect();

    format!("{NONCE_ATTR}={nonce}")
}

// Hi(str, salt, i):
async fn hi<'a>(s: &'a str, salt: &'a [u8], iter_count: u32) -> Result<[u8; 32], Error> {
    let mut mac = HmacReset::<Sha256>::new_from_slice(s.as_bytes()).map_err(Error::protocol)?;

    mac.update(salt);
    mac.update(&1u32.to_be_bytes());

    let mut u = mac.finalize_reset().into_bytes();
    let mut hi = u;

    for i in 1..iter_count {
        mac.update(u.as_slice());
        u = mac.finalize_reset().into_bytes();
        hi = hi.iter().zip(u.iter()).map(|(&a, &b)| a ^ b).collect();

        // For large iteration counts, this process can take a long time and block the event loop.
        // It was measured as taking ~50ms for 4096 iterations (the default) on a developer machine.
        // If we want to yield every 10-100us (as generally advised for tokio), then we can yield
        // every 5 iterations which should be every ~50us.
        if i % 5 == 0 {
            rt::yield_now().await;
        }
    }

    Ok(hi.into())
}
