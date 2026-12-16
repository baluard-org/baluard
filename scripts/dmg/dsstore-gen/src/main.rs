//! Generate the Baluard DMG volume's `.DS_Store` on Linux.
//!
//! Window/record shape vendored from cargo-codesign's Apache-2.0 `ds_store`
//! module (src/ds_store/, license file included) with Baluard's additions:
//! dark background reals + white label colors (Finder derives label contrast
//! from these, not from the background image) and the `icvl` default-view
//! record Chromium and mkdmg also write.
//!
//! argv: app-name volume-name width height icon-size app-x app-y drop-x drop-y out-path

mod ds_store;

use ds_store::DsStoreBuilder;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let num = |i: usize| args[i].parse::<u32>().expect("numeric argument");
    let ds = DsStoreBuilder::new(args[0].clone(), args[1].clone())
        .window_size(num(2), num(3))
        .icon_size(num(4))
        .app_position(num(5), num(6))
        .apps_link_position(num(7), num(8))
        .build()
        .encode();
    std::fs::write(&args[9], ds).expect("write .DS_Store");
}
