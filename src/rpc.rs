//! The wallet RPC profile shares the pinned descriptor with the Go mobile client.

use std::sync::LazyLock;

use http::uri::PathAndQuery;
use prost::Message;
use prost_reflect::{
    DescriptorPool, DynamicMessage, MapKey, MessageDescriptor, MethodDescriptor, ReflectMessage,
    SerializeOptions, Value,
};
use tokio_util::sync::CancellationToken;
use tonic::{
    codec::{BufferSettings, Codec, DecodeBuf, Decoder, EncodeBuf, Encoder},
    Request, Status, Streaming,
};

use crate::{Error, Session};

const WALLET_DESCRIPTOR: &[u8] = include_bytes!("../resources/wallet_rpc.protoset");
const RPC_RESPONSE_LIMIT: usize = 200 * 1024 * 1024;

pub(crate) fn wallet_pool() -> Result<&'static DescriptorPool, Error> {
    static WALLET: LazyLock<Result<DescriptorPool, prost_reflect::DescriptorError>> =
        LazyLock::new(|| DescriptorPool::decode(WALLET_DESCRIPTOR));
    WALLET.as_ref().map_err(|_| Error::Method)
}

/// The four unary and two server-streaming RPCs used by the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    GetInfo,
    ChannelBalance,
    AddInvoice,
    LookupInvoice,
    SendPaymentV2,
    TrackPaymentV2,
}

impl Method {
    pub const fn name(self) -> &'static str {
        match self {
            Self::GetInfo => "lnrpc.Lightning.GetInfo",
            Self::ChannelBalance => "lnrpc.Lightning.ChannelBalance",
            Self::AddInvoice => "lnrpc.Lightning.AddInvoice",
            Self::LookupInvoice => "lnrpc.Lightning.LookupInvoice",
            Self::SendPaymentV2 => "routerrpc.Router.SendPaymentV2",
            Self::TrackPaymentV2 => "routerrpc.Router.TrackPaymentV2",
        }
    }

    pub const fn permission(self) -> (&'static str, &'static str) {
        match self {
            Self::GetInfo => ("info", "read"),
            Self::ChannelBalance | Self::TrackPaymentV2 => ("offchain", "read"),
            Self::AddInvoice => ("invoices", "write"),
            Self::LookupInvoice => ("invoices", "read"),
            Self::SendPaymentV2 => ("offchain", "write"),
        }
    }

    pub(crate) fn descriptor(self) -> Result<MethodDescriptor, Error> {
        let (service, method) = self.name().rsplit_once('.').ok_or(Error::Method)?;
        #[cfg(not(feature = "full-rpc"))]
        let pool = wallet_pool()?;
        #[cfg(feature = "full-rpc")]
        let pool = crate::full::pool()?;
        pool.get_service_by_name(service)
            .and_then(|service| {
                service
                    .methods()
                    .find(|candidate| candidate.name() == method)
            })
            .ok_or(Error::Method)
    }
}

fn target(method: &MethodDescriptor) -> Result<PathAndQuery, Error> {
    format!("/{}/{}", method.parent_service().full_name(), method.name())
        .parse()
        .map_err(|_| Error::Method)
}

fn request(message: MessageDescriptor, input: &str) -> Result<Request<DynamicMessage>, Error> {
    let mut parser = serde_json::Deserializer::from_str(input);
    let decoded = DynamicMessage::deserialize(message, &mut parser).map_err(|_| Error::Request)?;
    parser.end().map_err(|_| Error::Request)?;
    Ok(Request::new(decoded))
}

fn json(message: DynamicMessage) -> Result<String, Error> {
    let mut value = message
        .serialize_with_options(
            serde_json::value::Serializer,
            &SerializeOptions::new()
                .use_proto_field_name(true)
                .skip_default_fields(false),
        )
        .map_err(|_| Error::Response)?;
    emit_unpopulated(&message, &mut value);
    serde_json::to_string(&value).map_err(|_| Error::Response)
}

fn emit_unpopulated(message: &DynamicMessage, json: &mut serde_json::Value) {
    let Some(fields) = json.as_object_mut() else {
        return;
    };
    let descriptor = message.descriptor();
    if descriptor.full_name().starts_with("google.protobuf.") {
        return;
    }
    for field in descriptor.fields() {
        if field.supports_presence() && !message.has_field(&field) {
            if field.containing_oneof().is_none() {
                // Go protojson EmitUnpopulated writes null for absent messages
                // and explicit proto2 fields. Absent oneof members are omitted.
                fields.insert(field.name().into(), serde_json::Value::Null);
            }
        } else if let Some(value) = fields.get_mut(field.name()) {
            emit_nested_unpopulated(message.get_field(&field).as_ref(), value);
        }
    }
}

fn emit_nested_unpopulated(value: &Value, json: &mut serde_json::Value) {
    match (value, json) {
        (Value::Message(message), json) => emit_unpopulated(message, json),
        (Value::List(items), serde_json::Value::Array(array)) => {
            for (item, json) in items.iter().zip(array) {
                emit_nested_unpopulated(item, json);
            }
        }
        (Value::Map(items), serde_json::Value::Object(object)) => {
            for (key, item) in items {
                let key = match key {
                    MapKey::String(value) => std::borrow::Cow::Borrowed(value.as_str()),
                    MapKey::Bool(value) => {
                        std::borrow::Cow::Borrowed(if *value { "true" } else { "false" })
                    }
                    MapKey::I32(value) => std::borrow::Cow::Owned(value.to_string()),
                    MapKey::U32(value) => std::borrow::Cow::Owned(value.to_string()),
                    MapKey::I64(value) => std::borrow::Cow::Owned(value.to_string()),
                    MapKey::U64(value) => std::borrow::Cow::Owned(value.to_string()),
                };
                if let Some(json) = object.get_mut(key.as_ref()) {
                    emit_nested_unpopulated(item, json);
                }
            }
        }
        _ => {}
    }
}

pub(crate) async fn unary_json(
    session: &Session,
    method: MethodDescriptor,
    input: &str,
) -> Result<String, Error> {
    if method.is_client_streaming() || method.is_server_streaming() {
        return Err(Error::Method);
    }
    let path = target(&method)?;
    let mut request = request(method.input(), input)?;
    let mut client = grpc(session, &mut request)?;
    let response = tokio::select! {
        biased;
        () = session.closing.cancelled() => return Err(Error::Closed),
        response = async {
            client.ready().await.map_err(|_| Error::Closed)?;
            client.unary(request, path, DynamicCodec(method.output())).await.map_err(Error::from)
        } => response?,
    };
    json(response.into_inner())
}

pub(crate) async fn stream_json(
    session: &Session,
    method: MethodDescriptor,
    input: &str,
) -> Result<RpcStream, Error> {
    if method.is_client_streaming() || !method.is_server_streaming() {
        return Err(Error::Method);
    }
    let path = target(&method)?;
    let mut request = request(method.input(), input)?;
    let mut client = grpc(session, &mut request)?;
    let response = tokio::select! {
        biased;
        () = session.closing.cancelled() => return Err(Error::Closed),
        response = async {
            client.ready().await.map_err(|_| Error::Closed)?;
            client.server_streaming(request, path, DynamicCodec(method.output())).await.map_err(Error::from)
        } => response?,
    };
    Ok(RpcStream {
        response: response.into_inner(),
        closing: session.closing.clone(),
    })
}

fn grpc<T>(
    session: &Session,
    request: &mut Request<T>,
) -> Result<tonic::client::Grpc<crate::transport::mailbox::Http2Channel>, Error> {
    let mailbox = session.mailbox.lock();
    let mailbox = mailbox
        .as_ref()
        .filter(|mailbox| mailbox.is_live())
        .ok_or(Error::Closed)?;
    let auth = mailbox.auth.lock();
    let auth = auth.as_ref().ok_or(Error::Closed)?;
    request.metadata_mut().insert("macaroon", auth.metadata()?);
    Ok(tonic::client::Grpc::new(mailbox.channel.clone())
        .max_decoding_message_size(RPC_RESPONSE_LIMIT))
}

/// Server updates in arrival order. A successful end is returned as `None`.
/// Drop the stream to cancel the corresponding gRPC call.
pub struct RpcStream {
    response: Streaming<DynamicMessage>,
    closing: CancellationToken,
}

impl RpcStream {
    pub async fn message(&mut self) -> Result<Option<String>, Error> {
        tokio::select! {
            biased;
            () = self.closing.cancelled() => Err(Error::Closed),
            message = self.response.message() => message?.map(json).transpose(),
        }
    }
}

struct DynamicCodec(MessageDescriptor);

impl Codec for DynamicCodec {
    type Encode = DynamicMessage;
    type Decode = DynamicMessage;
    type Encoder = DynamicEncoder;
    type Decoder = DynamicDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        DynamicEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        DynamicDecoder(self.0.clone())
    }
}

struct DynamicEncoder;

impl Encoder for DynamicEncoder {
    type Item = DynamicMessage;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(dst)
            .map_err(|_| Status::internal("invalid protobuf request"))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

struct DynamicDecoder(MessageDescriptor);

impl Decoder for DynamicDecoder {
    type Item = DynamicMessage;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        DynamicMessage::decode(self.0.clone(), src)
            .map(Some)
            .map_err(|_| Status::internal("invalid protobuf response"))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_permissions_and_directions_match_go_profile() {
        let go = include_str!("../resources/rpc_permissions.go");
        let methods = [
            (Method::GetInfo, false),
            (Method::ChannelBalance, false),
            (Method::AddInvoice, false),
            (Method::LookupInvoice, false),
            (Method::SendPaymentV2, true),
            (Method::TrackPaymentV2, true),
        ];
        assert_eq!(go.matches("{Entity:").count(), methods.len());
        for (method, streaming) in methods {
            let descriptor = method.descriptor().expect("method descriptor");
            let path = target(&descriptor).unwrap();
            let (entity, action) = method.permission();
            assert!(go.contains(&format!(
                "\"{}\": {{\n\t\t{{Entity: \"{entity}\", Action: \"{action}\"}},",
                path.as_str()
            )));
            assert_eq!(descriptor.is_server_streaming(), streaming);
            assert!(!descriptor.is_client_streaming());
        }
    }

    #[test]
    fn wallet_json_matches_go_names_and_unpopulated_fields() {
        let method = Method::ChannelBalance.descriptor().unwrap();
        let balance: serde_json::Value =
            serde_json::from_str(&json(DynamicMessage::new(method.output())).unwrap()).unwrap();
        assert_eq!(
            balance.get("balance"),
            Some(&serde_json::Value::String("0".into()))
        );
        assert_eq!(balance.get("local_balance"), Some(&serde_json::Value::Null));
        assert!(balance.get("localBalance").is_none());

        let method = Method::TrackPaymentV2.descriptor().unwrap();
        let request = request(method.input(), r#"{"payment_hash":"aGk="}"#)
            .unwrap()
            .into_inner();
        assert_eq!(
            request
                .get_field_by_name("payment_hash")
                .unwrap()
                .as_bytes()
                .unwrap(),
            &bytes::Bytes::from_static(b"hi")
        );
    }
}
