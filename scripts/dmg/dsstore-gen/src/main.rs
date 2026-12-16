use cargo_codesign::ds_store::DsStoreBuilder;

// argv: app-name volume-name width height icon-size app-x app-y drop-x drop-y out-path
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
