//! Times the production Keccacheck setup and streaming prove paths.
//!
//! ```sh
//! RAYON_NUM_THREADS=16 cargo run -p mirage-prover --release --example bench_production -- erc20 3
//! RAYON_NUM_THREADS=16 cargo run -p mirage-prover --release --example bench_production -- native 3
//! ```

use std::time::Instant;

use ark_bn254::Fr;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use mirage_relation::native::{KeccacheckNativeCircuit, NativeBounds};
use mirage_relation::{Bounds, KeccacheckReceiptCircuit};

fn main() {
    let mut args = std::env::args().skip(1);
    let relation = args.next().unwrap_or_else(|| "erc20".into());
    let runs: usize = args.next().map_or(3, |n| n.parse().expect("run count"));
    let native = match relation.as_str() {
        "erc20" => false,
        "native" => true,
        other => panic!("unknown relation {other}"),
    };

    let cs = ConstraintSystem::<Fr>::new_ref();
    let t = Instant::now();
    if native {
        KeccacheckNativeCircuit::prove(
            NativeBounds::default(),
            mirage_relation::native::fixture::genuine(),
        )
        .generate_constraints(cs.clone())
        .expect("synthesis");
    } else {
        KeccacheckReceiptCircuit::prove(Bounds::default(), mirage_relation::fixture::genuine())
            .generate_constraints(cs.clone())
            .expect("synthesis");
    }
    assert!(
        cs.is_satisfied().expect("satisfiability"),
        "witness unsatisfied"
    );
    println!(
        "{relation}: {} constraints, synthesis {:.1}s",
        cs.num_constraints(),
        t.elapsed().as_secs_f64()
    );
    drop(cs);

    let t = Instant::now();
    let prove: Box<dyn Fn(u64)> = if native {
        let keys =
            mirage_prover::native::setup_keccacheck(NativeBounds::default(), 0).expect("setup");
        let witness = mirage_relation::native::fixture::genuine();
        Box::new(move |seed| {
            mirage_prover::native::prove_keccacheck_seeded(
                &keys,
                NativeBounds::default(),
                &witness,
                seed,
            )
            .expect("prove");
        })
    } else {
        let keys = mirage_prover::setup_keccacheck(Bounds::default(), 0).expect("setup");
        let witness = mirage_relation::fixture::genuine();
        Box::new(move |seed| {
            mirage_prover::prove_keccacheck_seeded(&keys, Bounds::default(), &witness, seed)
                .expect("prove");
        })
    };
    println!("{relation}: setup {:.1}s", t.elapsed().as_secs_f64());

    let mut times = Vec::with_capacity(runs);
    for seed in 0..runs as u64 {
        let t = Instant::now();
        prove(seed + 1);
        let secs = t.elapsed().as_secs_f64();
        println!("{relation}: prove run {} {secs:.1}s", seed + 1);
        times.push(secs);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{relation}: prove median {:.1}s, min {:.1}s, max {:.1}s",
        times[times.len() / 2],
        times[0],
        times[times.len() - 1]
    );
}
