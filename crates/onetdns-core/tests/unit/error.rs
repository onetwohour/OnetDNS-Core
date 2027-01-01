#[expect(dead_code)]
mod renamed {
    struct Box;
    struct Error;
    struct Result;
    struct Send;
    struct String;
    struct Sync;

    pub fn fail(text: &str) -> crate::error::BoxResult<()> {
        crate::bail!("{text}: {}", crate::anyhow!(text.len()))
    }
}

#[test]
fn the_macros_take_no_name_from_the_module_that_uses_them() {
    let error = renamed::fail("four").unwrap_err();
    assert_eq!(error.to_string(), "four: 4");
}
