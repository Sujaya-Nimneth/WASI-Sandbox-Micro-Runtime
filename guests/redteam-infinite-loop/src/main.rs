use std::hint::black_box;

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "spin".into());
    println!("redteam-infinite-loop (WASI 0.3): entering unyielding loop mode={mode}");

    let mut acc: u64 = 1;
    loop {
        acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        black_box(acc);
    }
}
