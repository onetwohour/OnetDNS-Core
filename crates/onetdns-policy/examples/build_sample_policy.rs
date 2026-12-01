/// Builds the sample policy plugin.
fn main() {
    let wasm = wat::parse_str(include_str!("sample_policy.wat")).expect("WAT 컴파일");
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "sample_policy.wasm".to_string());
    std::fs::write(&out, &wasm).expect("wasm 쓰기");
    eprintln!("wrote {out} ({} bytes)", wasm.len());
}
