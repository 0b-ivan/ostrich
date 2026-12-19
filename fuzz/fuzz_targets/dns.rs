#![no_main]

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::serialize::binary::BinDecodable;
use libfuzzer_sys::fuzz_target;
use ostrich::{live::BlockResponse, resolver::block_message};

fuzz_target!(|wire: &[u8]| {
    let Ok(msg) = Message::from_bytes(wire) else {
        return;
    };
    if msg.message_type() != MessageType::Query || msg.op_code() != OpCode::Query {
        return;
    }
    let Some(q) = msg.queries().first() else {
        return;
    };
    let reply = block_message(&msg, q, BlockResponse::NxDomain).unwrap();
    let reply = Message::from_bytes(&reply).unwrap();
    assert_eq!(reply.id(), msg.id());
    assert_eq!(reply.response_code(), ResponseCode::NXDomain);
    assert_eq!(reply.queries(), std::slice::from_ref(q));
});
