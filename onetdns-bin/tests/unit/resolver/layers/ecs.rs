use super::*;
use crate::native::backend::Resolver;
use crate::resolver::layers::testing::*;
use onetdns_proto::{RecordType, ResponseCode};

#[test]
fn ecs_option_attached() {
    let inner = Mock::new(1, ResponseCode::NoError.0);
    let layer = over(inner, EcsLayer::new("203.0.113.5".parse().unwrap()));

    let option = layer.option.as_ref().expect("ECS 옵션이 부착되어야 함");
    assert_eq!(option.0, 8);
    assert_eq!(option.1, vec![0x00, 0x01, 24, 0, 203, 0, 113]);

    let resp = layer.resolve(&query("x.test", RecordType::A));
    assert!(resp.is_some());
}
