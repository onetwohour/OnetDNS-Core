use super::*;

#[test]
fn published_vectors_derive_the_same_keys() {
    let long = (
        &b"passwordPASSWORDpassword"[..],
        &b"saltSALTsaltSALTsaltSALTsaltSALTsalt"[..],
    );
    let vectors = [
        (
            (&b"password"[..], &b"salt"[..]),
            1,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
        ),
        (
            (b"password", b"salt"),
            2,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
        ),
        (
            (b"password", b"salt"),
            4096,
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
        ),
        (
            long,
            4096,
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1",
        ),
    ];
    for ((password, salt), iterations, key) in vectors {
        let mut derived = Pbkdf2::start(password, salt);
        for times in [iterations / 3, iterations - 1 - iterations / 3] {
            derived.iterate(times);
        }
        assert_eq!(onetdns_core::to_hex(&derived.finish()[..]), key);
    }
}
