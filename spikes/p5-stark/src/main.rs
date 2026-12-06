//! `p5-stark-spike sweep` prints the security sweep; `p5-stark-spike measure
//! [runs]` prints proof size and timings for the candidate parameter sets.

#![forbid(unsafe_code)]
#![warn(clippy::too_many_lines)]

use std::process::ExitCode;

use p5_stark_spike::SpikeError;
use p5_stark_spike::bench::{measure_row, sweep_ext};
use p5_stark_spike::config::{Ext4, Ext5, Ext8, FriSettings};

/// Candidate `(extension degree, log_blowup, queries)` sets to measure: the
/// minimal query counts from `sweep` for conjectured and proven 128 bits.
const CANDIDATES: [(usize, usize, usize); 10] = [
    (5, 2, 57),
    (5, 3, 38),
    (5, 4, 29),
    (5, 5, 23),
    (5, 2, 121),
    (5, 3, 80),
    (5, 4, 61),
    (5, 5, 50),
    (8, 4, 57),
    (8, 5, 45),
];

fn sweep() -> Result<String, SpikeError> {
    let mut out = String::from(
        "| EF degree | blowup | bucket | min queries, conjectured >= 128 (conj/proven bits) | height | min queries, proven >= 128 (conj/proven bits) | height |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    sweep_ext::<Ext4>(&mut out)?;
    sweep_ext::<Ext5>(&mut out)?;
    sweep_ext::<Ext8>(&mut out)?;
    Ok(out)
}

fn measure(runs: usize) -> Result<String, SpikeError> {
    let mut out = String::from(
        "| EF degree | blowup | queries | bucket | height | conj/proven bits | proof | blob | prove (median) | verify (median) |\n\
         | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for (degree, log_blowup, queries) in CANDIDATES {
        let fri = FriSettings::new(log_blowup, queries);
        match degree {
            4 => measure_row::<Ext4>(&fri, runs, &mut out)?,
            5 => measure_row::<Ext5>(&fri, runs, &mut out)?,
            _ => measure_row::<Ext8>(&fri, runs, &mut out)?,
        }
    }
    Ok(out)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("sweep") => sweep(),
        Some("measure") => {
            let runs = args.get(2).and_then(|r| r.parse().ok()).unwrap_or(10);
            measure(runs)
        }
        _ => {
            eprintln!("usage: p5-stark-spike sweep | measure [runs]");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(table) => {
            print!("{table}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
