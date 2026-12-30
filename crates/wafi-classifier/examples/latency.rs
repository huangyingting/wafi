//! Latency and throughput of the classifier by prompt length, for the
//! evaluation's L2 scenario (scripts/bench/eval/classifier.sh):
//! `latency <model dir> <f32|f16|bf16|int8> <threads> [tokens...]`.
//!
//! For each length, a text of about that many tokens is scored one at a time
//! (p50 and p99 over the runs), then single-threaded batches of 64-token texts
//! give prompts a second for one core. One JSON line a measurement.

use std::time::Instant;

const WORDS: &[&str] = &[
    "please",
    "summarize",
    "the",
    "following",
    "report",
    "about",
    "quarterly",
    "sales",
    "in",
    "our",
    "northern",
    "region",
    "and",
    "list",
    "three",
    "risks",
    "for",
    "next",
    "year",
];

/// A text of about `tokens` tokens, measured with the classifier itself.
fn text_of(classifier: &wafi_classifier::Classifier, tokens: usize) -> anyhow::Result<String> {
    let mut words = tokens.max(1);
    for _ in 0..6 {
        let text: Vec<&str> = (0..words).map(|i| WORDS[i % WORDS.len()]).collect();
        let text = text.join(" ");
        let got = classifier.score(&text)?.tokens;
        if got.abs_diff(tokens) <= tokens / 50 + 1 {
            return Ok(text);
        }
        words = (words * tokens / got.max(1)).max(1);
    }
    let text: Vec<&str> = (0..words).map(|i| WORDS[i % WORDS.len()]).collect();
    Ok(text.join(" "))
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().expect("model directory"));
    let precision: wafi_classifier::Precision =
        args.next().map_or(Ok(Default::default()), |p| p.parse())?;
    let threads: usize = args.next().map_or(4, |t| t.parse().unwrap());
    let mut lengths: Vec<usize> = args.map(|a| a.parse().unwrap()).collect();
    if lengths.is_empty() {
        lengths = vec![32, 128, 512, 1024, 2048];
    }
    let options = wafi_classifier::Options {
        threads,
        precision,
        ..Default::default()
    };
    let classifier = wafi_classifier::Classifier::load(&dir, "INJECTION", options)?;
    let precision = format!("{precision:?}").to_lowercase();
    for &tokens in &lengths {
        let text = text_of(&classifier, tokens)?;
        let actual = classifier.score(&text)?.tokens;
        let runs = if tokens <= 512 { 40 } else { 12 };
        let mut ms = Vec::with_capacity(runs);
        for _ in 0..runs {
            let t = Instant::now();
            std::hint::black_box(classifier.score(&text)?);
            ms.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        ms.sort_by(f64::total_cmp);
        println!(
            "{{\"kind\":\"latency\",\"precision\":\"{precision}\",\"threads\":{threads},\"tokens\":{actual},\"runs\":{runs},\"p50_ms\":{:.2},\"p99_ms\":{:.2}}}",
            percentile(&ms, 0.5),
            percentile(&ms, 0.99)
        );
    }
    // Prompts a second for one core: batches of 64-token texts, one thread.
    let single = wafi_classifier::Classifier::load(
        &dir,
        "INJECTION",
        wafi_classifier::Options {
            threads: 1,
            precision: precision.parse()?,
            ..Default::default()
        },
    )?;
    let text = text_of(&single, 64)?;
    let batch: Vec<&str> = std::iter::repeat_n(text.as_str(), 16).collect();
    single.score_batch(&batch)?;
    let t = Instant::now();
    let mut scored = 0;
    while t.elapsed().as_secs_f64() < 5.0 {
        std::hint::black_box(single.score_batch(&batch)?);
        scored += batch.len();
    }
    println!(
        "{{\"kind\":\"throughput\",\"precision\":\"{precision}\",\"threads\":1,\"tokens\":64,\"batch\":16,\"prompts_per_s\":{:.1}}}",
        scored as f64 / t.elapsed().as_secs_f64()
    );
    Ok(())
}
