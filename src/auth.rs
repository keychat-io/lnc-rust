//! Read the signed grant's advertised bakery operations without modifying the macaroon.
//! The node verifies the signature, caveats, and per-RPC authorization.

use std::collections::{BTreeMap, BTreeSet};

use prost_reflect::DynamicMessage;
use tonic::metadata::{Ascii, MetadataValue};
use zeroize::Zeroizing;

use crate::{rpc, Error};

const BAKERY_VERSION: u8 = 3;
const SIGNATURE_LEN: usize = 32;

pub(crate) struct Auth {
    macaroon: Zeroizing<String>,
    permissions: Option<Permissions>,
}

struct Permissions {
    operations: BTreeMap<String, BTreeSet<String>>,
    read_only: bool,
}

impl Auth {
    pub(crate) fn from_noise(data: &[u8]) -> Result<Self, Error> {
        let hex = std::str::from_utf8(data)
            .ok()
            .and_then(|text| text.strip_prefix("Macaroon: "))
            .ok_or(Error::Authentication)?;
        let binary = Zeroizing::new(hex::decode(hex).map_err(|_| Error::Authentication)?);
        let id = macaroon_id(&binary).ok_or(Error::Authentication)?;
        Ok(Self {
            macaroon: Zeroizing::new(hex.to_owned()),
            permissions: permissions(id),
        })
    }

    pub(crate) fn metadata(&self) -> Result<MetadataValue<Ascii>, Error> {
        let mut value =
            MetadataValue::try_from(self.macaroon.as_str()).map_err(|_| Error::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }

    pub(crate) fn has_permission(&self, entity: &str, action: &str) -> bool {
        self.permissions
            .as_ref()
            .and_then(|permissions| permissions.operations.get(entity))
            .is_some_and(|actions| actions.contains(action))
    }

    pub(crate) fn is_read_only(&self) -> bool {
        self.permissions
            .as_ref()
            .is_some_and(|permissions| permissions.read_only)
    }
}

fn permissions(id: &[u8]) -> Option<Permissions> {
    let proto = id.strip_prefix(&[BAKERY_VERSION])?;
    let descriptor = rpc::wallet_pool()
        .ok()?
        .get_message_by_name("lnrpc.MacaroonId")?;
    let message = DynamicMessage::decode(descriptor, proto).ok()?;
    let ops = message.get_field_by_name("ops")?;
    let mut permissions = Permissions {
        operations: BTreeMap::new(),
        read_only: true,
    };
    for op in ops.as_list()? {
        let op = op.as_message()?;
        let entity = op.get_field_by_name("entity")?.as_str()?.to_owned();
        let actions = op.get_field_by_name("actions")?;
        let mut allowed = BTreeSet::new();
        for action in actions.as_list()? {
            let action = action.as_str()?;
            permissions.read_only &= action == "read";
            allowed.insert(action.to_owned());
        }
        // Go's HasPermissions uses the last declaration for each entity, and
        // IsReadOnly considers every operation including earlier declarations.
        permissions.operations.insert(entity, allowed);
    }
    Some(permissions)
}

fn macaroon_id(data: &[u8]) -> Option<&[u8]> {
    match data.first()? {
        2 => macaroon_v2(&data[1..]),
        b'0'..=b'9' | b'a'..=b'f' => macaroon_v1(data),
        _ => None,
    }
}

fn macaroon_v2(mut data: &[u8]) -> Option<&[u8]> {
    const END: u64 = 0;
    const LOCATION: u64 = 1;
    const IDENTIFIER: u64 = 2;
    const VERIFICATION_ID: u64 = 4;
    const SIGNATURE: u64 = 6;

    let (mut field, mut value) = v2_packet(&mut data)?;
    if field == LOCATION {
        (field, value) = v2_packet(&mut data)?;
    }
    if field != IDENTIFIER || v2_packet(&mut data)?.0 != END {
        return None;
    }
    let id = value;
    loop {
        let (mut field, value) = v2_packet(&mut data)?;
        if field == END {
            break;
        }
        let has_location = field == LOCATION && !value.is_empty();
        if field == LOCATION {
            field = v2_packet(&mut data)?.0;
        }
        if field != IDENTIFIER {
            return None;
        }
        match v2_packet(&mut data)?.0 {
            END if !has_location => {}
            VERIFICATION_ID if v2_packet(&mut data)?.0 == END => {}
            _ => return None,
        }
    }
    let (field, signature) = v2_packet(&mut data)?;
    (field == SIGNATURE && signature.len() == SIGNATURE_LEN).then_some(id)
}

fn v2_packet<'a>(data: &mut &'a [u8]) -> Option<(u64, &'a [u8])> {
    let field = prost::encoding::decode_varint(data).ok()?;
    if field > i32::MAX as u64 {
        return None;
    }
    if field == 0 {
        return Some((field, &[]));
    }
    let length = prost::encoding::decode_varint(data).ok()?;
    let length = i32::try_from(length).ok()? as usize;
    let (value, rest) = data.split_at_checked(length)?;
    *data = rest;
    Some((field, value))
}

fn macaroon_v1(mut data: &[u8]) -> Option<&[u8]> {
    let (b"location", _) = v1_packet(&mut data)? else {
        return None;
    };
    let (b"identifier", id) = v1_packet(&mut data)? else {
        return None;
    };
    let mut verification = false;
    let mut location = false;
    loop {
        match v1_packet(&mut data)? {
            (b"signature", signature) => {
                return (signature.len() == SIGNATURE_LEN).then_some(id);
            }
            (b"cid", _) => {
                verification = false;
                location = false;
            }
            (b"vid", _) if !verification => verification = true,
            (b"cl", value) if !location => location = !value.is_empty(),
            _ => return None,
        }
    }
}

fn v1_packet<'a>(data: &mut &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let length = std::str::from_utf8(data.get(..4)?).ok()?;
    let length = usize::from_str_radix(length, 16).ok()?;
    let (packet, rest) = data.split_at_checked(length)?;
    *data = rest;
    let packet = packet.get(4..)?.strip_suffix(b"\n")?;
    let space = packet.iter().position(|&byte| byte == b' ')?;
    Some((&packet[..space], &packet[space + 1..]))
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::*;

    #[derive(Clone, PartialEq, Message)]
    struct MacaroonId {
        #[prost(message, repeated, tag = "3")]
        ops: Vec<Operation>,
    }

    #[derive(Clone, PartialEq, Message)]
    struct Operation {
        #[prost(string, tag = "1")]
        entity: String,
        #[prost(string, repeated, tag = "2")]
        actions: Vec<String>,
    }

    fn authorization(operations: &[(&str, &str)]) -> String {
        let mut id = vec![3];
        MacaroonId {
            ops: operations
                .iter()
                .map(|(entity, action)| Operation {
                    entity: (*entity).to_owned(),
                    actions: vec![(*action).to_owned()],
                })
                .collect(),
        }
        .encode(&mut id)
        .unwrap();
        let mut data = vec![2, 2];
        prost::encoding::encode_varint(id.len() as u64, &mut data);
        data.extend(id);
        data.extend([0, 0, 6, 32]);
        data.extend([0; 32]);
        format!("Macaroon: {}", hex::encode(data))
    }

    #[test]
    fn duplicate_entities_apply_last_for_permission_and_all_for_read_only() {
        let auth = authorization(&[
            ("offchain", "write"),
            ("offchain", "read"),
            ("info", "read"),
        ]);
        let auth = Auth::from_noise(auth.as_bytes()).expect("auth parsed");
        assert!(auth.has_permission("offchain", "read"));
        assert!(auth.has_permission("info", "read"));
        assert!(!auth.has_permission("offchain", "write"));
        assert!(!auth.is_read_only());
    }

    #[test]
    fn metadata_preserves_hex_and_rejects_additional_headers() {
        let auth = authorization(&[("info", "read")]);
        let parsed = Auth::from_noise(auth.as_bytes()).expect("auth parsed");
        assert!(parsed.is_read_only());
        let metadata = parsed.metadata().unwrap();
        assert_eq!(metadata, auth.strip_prefix("Macaroon: ").unwrap());
        assert!(metadata.is_sensitive());
        assert!(Auth::from_noise(format!("{auth}\r\nOther: value").as_bytes()).is_err());
        assert!(Auth::from_noise(b"Macaroon: 020203666f6f00000620").is_err());
    }
}
