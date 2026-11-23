//! `koru bench`: replay a labelled request corpus through the engine.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use koru_engine::Engine;
use koru_engine::raw::RawRequest;

#[derive(clap::Args)]
pub struct Args {
    /// Directory searched recursively for *.black and *.white files.
    dir: PathBuf,
    #[arg(long, default_value_t = 5)]
    threshold: u32,
    /// Print up to N attack samples that were not detected.
    #[arg(long, default_value_t = 0)]
    show_missed: usize,
    /// Print up to N normal samples that were flagged.
    #[arg(long, default_value_t = 0)]
    show_false_positives: usize,
}

#[derive(Default)]
struct Tally {
    /// Attack flagged, attack missed, normal flagged, normal passed.
    tp: usize,
    fn_: usize,
    fp: usize,
    tn: usize,
    unparsable: usize,
    engine_time: Duration,
    slowest: Duration,
    missed: Vec<PathBuf>,
    /// Flagged normal samples with a one-line reason each.
    false_positives: Vec<(PathBuf, String)>,
    /// Flagged attack samples by detector, for the per-detector summary.
    slow: Vec<(Duration, PathBuf)>,
    by_detector: std::collections::BTreeMap<&'static str, (usize, usize)>,
}

impl Tally {
    fn merge(&mut self, o: Tally) {
        self.tp += o.tp;
        self.fn_ += o.fn_;
        self.fp += o.fp;
        self.tn += o.tn;
        self.unparsable += o.unparsable;
        self.engine_time += o.engine_time;
        self.slowest = self.slowest.max(o.slowest);
        self.missed.extend(o.missed);
        self.false_positives.extend(o.false_positives);
        self.slow.extend(o.slow);
        for (k, (a, n)) in o.by_detector {
            let e = self.by_detector.entry(k).or_default();
            e.0 += a;
            e.1 += n;
        }
    }
}

fn collect(dir: &Path, out: &mut Vec<(PathBuf, bool)>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else {
            match path.extension().and_then(|e| e.to_str()) {
                Some("black") => out.push((path, true)),
                Some("white") => out.push((path, false)),
                _ => {}
            }
        }
    }
    Ok(())
}

fn percent(n: usize, d: usize) -> String {
    if d == 0 { "n/a".into() } else { format!("{:.2}%", n as f64 * 100.0 / d as f64) }
}

pub fn run(args: &Args) -> Result<ExitCode> {
    let mut samples = Vec::new();
    collect(&args.dir, &mut samples)?;
    if samples.is_empty() {
        bail!("no *.black or *.white files under {}", args.dir.display());
    }
    samples.sort();

    let engine = Engine::new();
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    let chunk = samples.len().div_ceil(workers);
    let started = Instant::now();

    let mut total = Tally::default();
    std::thread::scope(|scope| -> Result<()> {
        let handles: Vec<_> = samples
            .chunks(chunk)
            .map(|part| {
                let engine = &engine;
                scope.spawn(move || -> Result<Tally> {
                    let mut t = Tally::default();
                    for (path, is_attack) in part {
                        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
                        let Ok(req) = RawRequest::parse(&data) else {
                            t.unparsable += 1;
                            continue;
                        };
                        let view = req.view();
                        let t0 = Instant::now();
                        let verdict = engine.inspect(&view);
                        let dt = t0.elapsed();
                        let flagged = verdict.is_attack(args.threshold);
                        t.engine_time += dt;
                        t.slowest = t.slowest.max(dt);
                        if dt > Duration::from_millis(20) {
                            t.slow.push((dt, path.clone()));
                        }
                        if flagged {
                            let mut seen: Vec<&'static str> = verdict.findings.iter().map(|f| f.source).collect();
                            seen.sort_unstable();
                            seen.dedup();
                            for src in seen {
                                let e = t.by_detector.entry(src).or_default();
                                if *is_attack { e.0 += 1 } else { e.1 += 1 }
                            }
                        }
                        match (is_attack, flagged) {
                            (true, true) => t.tp += 1,
                            (true, false) => {
                                t.fn_ += 1;
                                t.missed.push(path.clone());
                            }
                            (false, true) => {
                                t.fp += 1;
                                let why = verdict
                                    .findings
                                    .iter()
                                    .map(|f| format!("{}@{}: {}", f.source, f.location, f.message))
                                    .collect::<Vec<_>>()
                                    .join(" | ");
                                t.false_positives.push((path.clone(), why));
                            }
                            (false, false) => t.tn += 1,
                        }
                    }
                    Ok(t)
                })
            })
            .collect();
        for h in handles {
            match h.join() {
                Ok(t) => total.merge(t?),
                Err(_) => bail!("a worker thread panicked"),
            }
        }
        Ok(())
    })?;

    let attacks = total.tp + total.fn_;
    let normal = total.fp + total.tn;
    let judged = attacks + normal;
    println!("samples          {} ({} attack, {} normal, {} unparsable)", samples.len(), attacks, normal, total.unparsable);
    println!("detection rate   {}  ({} of {} attacks flagged, {} missed)", percent(total.tp, attacks), total.tp, attacks, total.fn_);
    println!("false positives  {}  ({} of {} normal flagged)", percent(total.fp, normal), total.fp, normal);
    println!("accuracy         {}", percent(total.tp + total.tn, judged));
    if judged > 0 {
        println!(
            "engine time      {:.1} us/request average, {:.1} ms slowest, {:.2} s wall clock",
            total.engine_time.as_secs_f64() * 1e6 / judged as f64,
            total.slowest.as_secs_f64() * 1e3,
            started.elapsed().as_secs_f64()
        );
    }

    total.missed.sort();
    total.false_positives.sort();
    for p in total.missed.iter().take(args.show_missed) {
        println!("missed  {}", p.strip_prefix(&args.dir).unwrap_or(p).display());
    }
    for (p, why) in total.false_positives.iter().take(args.show_false_positives) {
        let short: String = why.chars().take(230).collect();
        println!("false+  {}  {short}", p.strip_prefix(&args.dir).unwrap_or(p).display());
    }
    if !total.by_detector.is_empty() {
        println!("by detector      (samples flagged where the detector fired: attack / normal)");
        for (name, (a, n)) in &total.by_detector {
            println!("  {name:<12} {a:>5} / {n}");
        }
    }
    total.slow.sort_by_key(|s| std::cmp::Reverse(s.0));
    for (dt, p) in total.slow.iter().take(5) {
        println!("slow    {:.0} ms  {}", dt.as_secs_f64() * 1e3, p.strip_prefix(&args.dir).unwrap_or(p).display());
    }
    Ok(ExitCode::SUCCESS)
}
