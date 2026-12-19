//! ML-DSA-44 zone keys in PKCS#8.

use onetdns_core::ml_dsa::{MlDsa44, ParameterSet, SigningKey};
use p256::pkcs8::der::asn1::OctetStringRef;
use p256::pkcs8::{
    AlgorithmIdentifierRef, EncodePrivateKey, Error, KeyError, ObjectIdentifier, PrivateKeyInfoRef,
    SecretDocument,
};

pub(super) struct MlDsa44Key(pub(super) SigningKey<MlDsa44>);

impl TryFrom<PrivateKeyInfoRef<'_>> for MlDsa44Key {
    type Error = Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> Result<Self, Error> {
        if info.algorithm.oid.as_bytes() != MlDsa44::OID {
            return Err(Error::KeyMalformed(KeyError::Invalid));
        }
        if info.algorithm.parameters.is_some() {
            return Err(Error::ParametersMalformed);
        }
        SigningKey::from_private_key(info.private_key.as_bytes())
            .map(Self)
            .ok_or(KeyError::Invalid.into())
    }
}

impl EncodePrivateKey for MlDsa44Key {
    fn to_pkcs8_der(&self) -> Result<SecretDocument, Error> {
        let private_key = self.0.private_key();
        let algorithm = AlgorithmIdentifierRef {
            oid: ObjectIdentifier::from_bytes(MlDsa44::OID).map_err(|_| KeyError::Invalid)?,
            parameters: None,
        };
        let info = PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(&private_key[..])?);
        Ok(SecretDocument::encode_msg(&info)?)
    }
}
