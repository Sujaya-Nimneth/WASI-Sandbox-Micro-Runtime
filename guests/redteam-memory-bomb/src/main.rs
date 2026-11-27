use std::hint::black_box;

fn main() {
    println!("redteam-memory-bomb: allocating 1 MiB chunks until ResourceLimiter traps");
    let mut slabs: Vec<Vec<u8>> = Vec::new();
    for mb in 1..=512usize {
        let mut chunk = vec![0xAAu8; 1024 * 1024];
        // Touch first and last byte so allocator cannot elide backing pages
        chunk[0] = (mb & 0xFF) as u8;
        let last = chunk.len() - 1;
        chunk[last] = 0x55;
        slabs.push(chunk);
        black_box(&slabs);
        println!("allocated_mb={mb}");
    }
}
