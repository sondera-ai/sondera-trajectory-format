//! Generates this crate's bindings from `contracts/`; see sondera-pb-build.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    sondera_pb_build::generate(
        "../../../viewer",
        &sondera_pb_build::Closure {
            prefixes: &["sondera/trajectory/"],
            ..Default::default()
        },
    )
}
