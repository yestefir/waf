use base64::{
    Engine, alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const GO_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

pub fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    STANDARD.encode(value).serialize(serializer)
}

pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| decode(&value).map_err(serde::de::Error::custom))
        .transpose()
        .map(Option::unwrap_or_default)
}

pub fn decode(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let value = value.replace(['\r', '\n'], "");
    GO_BASE64.decode(value)
}
