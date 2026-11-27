use std::time::Instant;

fn main() {
    let limit: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000)
        .min(2_000_000);

    let start = Instant::now();
    let mut is_prime = vec![true; limit + 1];
    is_prime[0] = false;
    if limit >= 1 {
        is_prime[1] = false;
    }

    let mut p = 2usize;
    while p * p <= limit {
        if is_prime[p] {
            let mut m = p * p;
            while m <= limit {
                is_prime[m] = false;
                m += p;
            }
        }
        p += 1;
    }

    let mut count = 0u64;
    let mut checksum = 0u64;
    for (idx, prime) in is_prime.iter().enumerate() {
        if *prime {
            count += 1;
            checksum = checksum.wrapping_add(idx as u64);
        }
    }

    let elapsed_us = start.elapsed().as_micros();
    println!("compute-bench: sieve_limit={limit} primes_found={count} checksum={checksum} guest_elapsed_us={elapsed_us}");
}
